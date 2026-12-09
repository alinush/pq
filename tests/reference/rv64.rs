//! RV64IM interpreter for the sig.golf / shrincspl-us machine model.
//!
//! Follows `ShrincsGolf/Riscv.lean` and `ShrincsGolf/Programs.lean` at the pinned
//! shrincs.golf commit:
//!
//! * Code lives in its own immutable address space: instruction `i` is at `0x1000 + 4i`.
//!   Fetching outside the code, or at a misaligned PC, fails at 0 cycles.
//! * Data memory is 16 MiB, zero except for the embedded data (loaded at `data_base`) and the
//!   program inputs. `sp` starts at `data_base`; every other register is zero.
//! * Every load/store must be in bounds and naturally aligned, otherwise the run fails
//!   (charged 1 cycle).
//! * `ECALL` with `t0 = 0` is `HASH(a0 = input, a1 = length, a2 = output)`: 130 cycles and one
//!   compression per 64-byte block. `t0 = 1` is `HALT` with exit code `a0` (1 cycle).
//! * Ordinary instructions cost 1 cycle; `MUL*`, `DIV*`, `REM*` (and `W` forms) cost 4.
//!
//! The random oracle `H` is abstract in the model. [`Oracle`] supplies a concrete one.

/// Size of data memory (16 MiB).
pub const MEMORY_BYTES: usize = 1 << 24;
/// Cycles charged per 64-byte HASH block (`ORACLE_QUERY_RISCV_CYCLES`).
pub const CYCLES_PER_COMPRESSION: u64 = 130;
/// Every program must halt within this many cycles (`CYCLE_LIMIT`); also used as a step limit.
pub const CYCLE_LIMIT: u64 = 1 << 36;

const CODE_BASE: u64 = 0x1000;
const PAGE_SHIFT: usize = 12;

/// A concrete instantiation of the model's random oracle: maps `64·k` input bytes (`k ≥ 1`)
/// to a 32-byte answer.
pub trait Oracle {
    fn hash(&mut self, input: &[u8], output: &mut [u8; 32]);
}

/// A program image: instruction words and the data bytes loaded at `data_base`.
#[derive(Clone)]
pub struct Image {
    code: Vec<Op>,
    data: Vec<u8>,
    data_base: usize,
}

impl Image {
    /// Build an image from little-endian instruction words and data bytes.
    ///
    /// Words that do not decode are kept as [`Op::Invalid`]; fetching one fails the run,
    /// exactly like the model.
    pub fn new(code_le: &[u8], data: &[u8]) -> Self {
        assert!(
            code_le.len().is_multiple_of(4),
            "code must be whole 32-bit words"
        );
        let code = code_le
            .chunks_exact(4)
            .map(|w| decode(u32::from_le_bytes(w.try_into().unwrap())))
            .collect();
        let data_base = 16 * ((MEMORY_BYTES - data.len()) / 16);
        Image {
            code,
            data: data.to_vec(),
            data_base,
        }
    }

    /// `4 × instructions + data bytes`, the size the leaderboard counts.
    pub fn byte_size(&self) -> usize {
        4 * self.code.len() + self.data.len()
    }

    /// Number of instruction words that do not decode as RV64IM.
    pub fn invalid_words(&self) -> usize {
        self.code
            .iter()
            .filter(|op| matches!(op, Op::Invalid))
            .count()
    }

    pub fn data_base(&self) -> usize {
        self.data_base
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// `HALT` with exit code 0.
    Success,
    /// A fault, or `HALT` with a nonzero exit code.
    Failure,
    /// Still running after `CYCLE_LIMIT` steps.
    Unfinished,
}

/// Result of one run, with the model's cost counters.
#[derive(Debug, Clone, Copy)]
pub struct Run {
    pub exit: Exit,
    pub cycles: u64,
    pub compressions: u64,
    pub hash_calls: u64,
    pub instructions: u64,
}

/// A reusable machine: 16 MiB of data memory, reset cheaply between runs by zeroing only
/// the pages the previous run wrote.
pub struct Machine {
    mem: Vec<u8>,
    dirty: Vec<bool>,
    regs: [u64; 32],
}

impl Default for Machine {
    fn default() -> Self {
        Self::new()
    }
}

impl Machine {
    pub fn new() -> Self {
        Machine {
            mem: vec![0; MEMORY_BYTES],
            dirty: vec![false; MEMORY_BYTES >> PAGE_SHIFT],
            regs: [0; 32],
        }
    }

    /// Zero memory and registers, load `image`'s data and the given inputs, set `sp`.
    pub fn load(&mut self, image: &Image, inputs: &[(usize, &[u8])]) {
        for (page, d) in self.dirty.iter_mut().enumerate() {
            if *d {
                self.mem[page << PAGE_SHIFT..(page + 1) << PAGE_SHIFT].fill(0);
                *d = false;
            }
        }
        self.regs = [0; 32];
        self.write(image.data_base, &image.data);
        for (addr, bytes) in inputs {
            self.write(*addr, bytes);
        }
        self.regs[2] = image.data_base as u64;
    }

    /// Read `len` bytes of memory (e.g. an output buffer after a run).
    pub fn read(&self, addr: usize, len: usize) -> &[u8] {
        &self.mem[addr..addr + len]
    }

    fn write(&mut self, addr: usize, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.mem[addr..addr + bytes.len()].copy_from_slice(bytes);
        self.mark(addr, bytes.len());
    }

    #[inline(always)]
    fn mark(&mut self, addr: usize, len: usize) {
        let pages = addr >> PAGE_SHIFT..=(addr + len - 1) >> PAGE_SHIFT;
        self.dirty[pages].fill(true);
    }

    #[inline(always)]
    fn set(&mut self, rd: u8, v: u64) {
        if rd != 0 {
            self.regs[rd as usize] = v;
        }
    }

    /// Bounds and natural-alignment check for a `width`-byte access at `addr`.
    #[inline(always)]
    fn access(addr: u64, width: u64) -> Option<usize> {
        if addr.checked_add(width)? <= MEMORY_BYTES as u64 && addr.is_multiple_of(width) {
            Some(addr as usize)
        } else {
            None
        }
    }

    #[inline(always)]
    fn load_mem(&self, addr: u64, width: u64) -> Option<u64> {
        let a = Self::access(addr, width)?;
        let m = &self.mem;
        Some(match width {
            1 => m[a] as u64,
            2 => u16::from_le_bytes([m[a], m[a + 1]]) as u64,
            4 => u32::from_le_bytes(m[a..a + 4].try_into().unwrap()) as u64,
            _ => u64::from_le_bytes(m[a..a + 8].try_into().unwrap()),
        })
    }

    #[inline(always)]
    fn store_mem(&mut self, addr: u64, width: u64, v: u64) -> Option<()> {
        let a = Self::access(addr, width)?;
        self.mem[a..a + width as usize].copy_from_slice(&v.to_le_bytes()[..width as usize]);
        self.dirty[a >> PAGE_SHIFT] = true; // naturally aligned: never crosses a page
        Some(())
    }

    /// Run `image` from `PC = 0x1000` until it halts, faults, or reaches the step limit.
    pub fn run(&mut self, image: &Image, oracle: &mut impl Oracle) -> Run {
        let mut pc: u64 = CODE_BASE;
        let mut r = Run {
            exit: Exit::Unfinished,
            cycles: 0,
            compressions: 0,
            hash_calls: 0,
            instructions: 0,
        };
        let mut hash_in: Vec<u8> = Vec::new();
        while r.instructions < CYCLE_LIMIT {
            r.instructions += 1;
            // Fetch: outside the code or misaligned fails at 0 cycles.
            if pc < CODE_BASE || !pc.is_multiple_of(4) {
                r.exit = Exit::Failure;
                return r;
            }
            let Some(&op) = image.code.get(((pc - CODE_BASE) / 4) as usize) else {
                r.exit = Exit::Failure;
                return r;
            };
            let mut next = pc.wrapping_add(4);
            let mut cost = 1;
            macro_rules! fail {
                () => {{
                    r.cycles += 1;
                    r.exit = Exit::Failure;
                    return r;
                }};
            }
            match op {
                Op::Invalid => {
                    r.exit = Exit::Failure;
                    return r;
                }
                Op::Lui { rd, imm } => self.set(rd, imm as u64),
                Op::Auipc { rd, imm } => self.set(rd, pc.wrapping_add(imm as u64)),
                Op::Jal { rd, imm } => {
                    self.set(rd, next);
                    next = pc.wrapping_add(imm as u64);
                }
                Op::Jalr { rd, rs1, imm } => {
                    let t = self.regs[rs1 as usize].wrapping_add(imm as u64) & !1;
                    self.set(rd, next);
                    next = t;
                }
                Op::Branch { f, rs1, rs2, imm } => {
                    let (a, b) = (self.regs[rs1 as usize], self.regs[rs2 as usize]);
                    let take = match f {
                        0 => a == b,
                        1 => a != b,
                        4 => (a as i64) < (b as i64),
                        5 => (a as i64) >= (b as i64),
                        6 => a < b,
                        _ => a >= b,
                    };
                    if take {
                        next = pc.wrapping_add(imm as u64);
                    }
                }
                Op::Load { f, rd, rs1, imm } => {
                    let addr = self.regs[rs1 as usize].wrapping_add(imm as u64);
                    let width = 1u64 << (f & 3);
                    let Some(v) = self.load_mem(addr, width) else {
                        fail!()
                    };
                    let v = match f {
                        0 => v as u8 as i8 as i64 as u64,
                        1 => v as u16 as i16 as i64 as u64,
                        2 => v as u32 as i32 as i64 as u64,
                        _ => v, // LD, LBU, LHU, LWU
                    };
                    self.set(rd, v);
                }
                Op::Store { f, rs1, rs2, imm } => {
                    let addr = self.regs[rs1 as usize].wrapping_add(imm as u64);
                    let v = self.regs[rs2 as usize];
                    if self.store_mem(addr, 1 << f, v).is_none() {
                        fail!()
                    }
                }
                Op::OpImm { f, rd, rs1, imm } => {
                    let a = self.regs[rs1 as usize];
                    let i = imm as u64;
                    let v = match f {
                        AluI::Addi => a.wrapping_add(i),
                        AluI::Slti => ((a as i64) < imm) as u64,
                        AluI::Sltiu => (a < i) as u64,
                        AluI::Xori => a ^ i,
                        AluI::Ori => a | i,
                        AluI::Andi => a & i,
                        AluI::Slli => a << (i & 63),
                        AluI::Srli => a >> (i & 63),
                        AluI::Srai => ((a as i64) >> (i & 63)) as u64,
                        AluI::Addiw => sx32(a.wrapping_add(i) as u32),
                        AluI::Slliw => sx32((a as u32) << (i & 31)),
                        AluI::Srliw => sx32((a as u32) >> (i & 31)),
                        AluI::Sraiw => ((a as i32) >> (i & 31)) as i64 as u64,
                    };
                    self.set(rd, v);
                }
                Op::Alu { f, rd, rs1, rs2 } => {
                    let (a, b) = (self.regs[rs1 as usize], self.regs[rs2 as usize]);
                    let v = match f {
                        Alu::Add => a.wrapping_add(b),
                        Alu::Sub => a.wrapping_sub(b),
                        Alu::Sll => a << (b & 63),
                        Alu::Slt => ((a as i64) < (b as i64)) as u64,
                        Alu::Sltu => (a < b) as u64,
                        Alu::Xor => a ^ b,
                        Alu::Srl => a >> (b & 63),
                        Alu::Sra => ((a as i64) >> (b & 63)) as u64,
                        Alu::Or => a | b,
                        Alu::And => a & b,
                        Alu::Addw => sx32((a as u32).wrapping_add(b as u32)),
                        Alu::Subw => sx32((a as u32).wrapping_sub(b as u32)),
                        Alu::Sllw => sx32((a as u32) << (b & 31)),
                        Alu::Srlw => sx32((a as u32) >> (b & 31)),
                        Alu::Sraw => ((a as i32) >> (b & 31)) as i64 as u64,
                        _ => {
                            cost = 4;
                            mul_div(f, a, b)
                        }
                    };
                    self.set(rd, v);
                }
                Op::Fence => {}
                Op::Ebreak => fail!(),
                Op::Ecall => match self.regs[5] {
                    0 => {
                        let (src, n, dst) = (self.regs[10], self.regs[11], self.regs[12]);
                        let ok = src % 8 == 0
                            && n > 0
                            && n % 64 == 0
                            && src.checked_add(n).is_some_and(|e| e <= MEMORY_BYTES as u64)
                            && dst % 8 == 0
                            && dst
                                .checked_add(32)
                                .is_some_and(|e| e <= MEMORY_BYTES as u64);
                        if !ok {
                            fail!()
                        }
                        let (src, n, dst) = (src as usize, n as usize, dst as usize);
                        // Read the whole input before writing: buffers may overlap.
                        hash_in.clear();
                        hash_in.extend_from_slice(&self.mem[src..src + n]);
                        let mut out = [0u8; 32];
                        oracle.hash(&hash_in, &mut out);
                        self.write(dst, &out);
                        let blocks = (n / 64) as u64;
                        r.hash_calls += 1;
                        r.compressions += blocks;
                        cost = CYCLES_PER_COMPRESSION * blocks;
                    }
                    1 => {
                        r.cycles += 1;
                        r.exit = if self.regs[10] == 0 {
                            Exit::Success
                        } else {
                            Exit::Failure
                        };
                        return r;
                    }
                    _ => fail!(),
                },
            }
            r.cycles += cost;
            pc = next;
        }
        r
    }
}

#[inline(always)]
fn sx32(v: u32) -> u64 {
    v as i32 as i64 as u64
}

fn mul_div(f: Alu, a: u64, b: u64) -> u64 {
    let (sa, sb) = (a as i64, b as i64);
    let (wa, wb) = (a as u32, b as u32);
    match f {
        Alu::Mul => a.wrapping_mul(b),
        Alu::Mulh => ((sa as i128 * sb as i128) >> 64) as u64,
        Alu::Mulhsu => ((sa as i128 * b as i128) >> 64) as u64,
        Alu::Mulhu => ((a as u128 * b as u128) >> 64) as u64,
        Alu::Div => {
            if b == 0 {
                u64::MAX
            } else {
                sa.wrapping_div(sb) as u64
            }
        }
        Alu::Divu => a.checked_div(b).unwrap_or(u64::MAX),
        Alu::Rem => {
            if b == 0 {
                a
            } else {
                sa.wrapping_rem(sb) as u64
            }
        }
        Alu::Remu => a.checked_rem(b).unwrap_or(a),
        Alu::Mulw => sx32(wa.wrapping_mul(wb)),
        Alu::Divw => {
            if wb == 0 {
                u64::MAX
            } else {
                (wa as i32).wrapping_div(wb as i32) as i64 as u64
            }
        }
        Alu::Divuw => sx32(wa.checked_div(wb).unwrap_or(u32::MAX)),
        Alu::Remw => {
            if wb == 0 {
                sx32(wa)
            } else {
                (wa as i32).wrapping_rem(wb as i32) as i64 as u64
            }
        }
        Alu::Remuw => sx32(wa.checked_rem(wb).unwrap_or(wa)),
        _ => unreachable!(),
    }
}

/// Pre-decoded instruction.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::enum_variant_names)]
pub enum Op {
    Invalid,
    Lui {
        rd: u8,
        imm: i64,
    },
    Auipc {
        rd: u8,
        imm: i64,
    },
    Jal {
        rd: u8,
        imm: i64,
    },
    Jalr {
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Branch {
        f: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
    },
    /// `f`: funct3 (0 LB, 1 LH, 2 LW, 3 LD, 4 LBU, 5 LHU, 6 LWU).
    Load {
        f: u8,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    /// `f`: log2 of the width.
    Store {
        f: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
    },
    OpImm {
        f: AluI,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Alu {
        f: Alu,
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    Fence,
    Ecall,
    Ebreak,
}

#[derive(Debug, Clone, Copy)]
pub enum AluI {
    Addi,
    Slti,
    Sltiu,
    Xori,
    Ori,
    Andi,
    Slli,
    Srli,
    Srai,
    Addiw,
    Slliw,
    Srliw,
    Sraiw,
}

#[derive(Debug, Clone, Copy)]
pub enum Alu {
    Add,
    Sub,
    Sll,
    Slt,
    Sltu,
    Xor,
    Srl,
    Sra,
    Or,
    And,
    Addw,
    Subw,
    Sllw,
    Srlw,
    Sraw,
    Mul,
    Mulh,
    Mulhsu,
    Mulhu,
    Div,
    Divu,
    Rem,
    Remu,
    Mulw,
    Divw,
    Divuw,
    Remw,
    Remuw,
}

/// Strict RV64IM decoder (plus `ECALL`/`EBREAK`/`FENCE`); anything else is `Invalid`.
pub fn decode(w: u32) -> Op {
    let opcode = w & 0x7f;
    let rd = ((w >> 7) & 31) as u8;
    let f3 = (w >> 12) & 7;
    let rs1 = ((w >> 15) & 31) as u8;
    let rs2 = ((w >> 20) & 31) as u8;
    let f7 = w >> 25;
    let imm_i = (w as i32 >> 20) as i64;
    let imm_s = (((w as i32) >> 25) << 5 | ((w >> 7) & 31) as i32) as i64;
    let imm_b = ((((w as i32) >> 31) << 12)
        | (((w >> 7) & 1) << 11) as i32
        | (((w >> 25) & 0x3f) << 5) as i32
        | (((w >> 8) & 0xf) << 1) as i32) as i64;
    let imm_u = (w & 0xffff_f000) as i32 as i64;
    let imm_j = ((((w as i32) >> 31) << 20)
        | (w & 0xff000) as i32
        | (((w >> 20) & 1) << 11) as i32
        | (((w >> 21) & 0x3ff) << 1) as i32) as i64;
    match opcode {
        0x37 => Op::Lui { rd, imm: imm_u },
        0x17 => Op::Auipc { rd, imm: imm_u },
        0x6f => Op::Jal { rd, imm: imm_j },
        0x67 if f3 == 0 => Op::Jalr {
            rd,
            rs1,
            imm: imm_i,
        },
        0x63 if f3 != 2 && f3 != 3 => Op::Branch {
            f: f3 as u8,
            rs1,
            rs2,
            imm: imm_b,
        },
        0x03 if f3 != 7 => Op::Load {
            f: f3 as u8,
            rd,
            rs1,
            imm: imm_i,
        },
        0x23 if f3 <= 3 => Op::Store {
            f: f3 as u8,
            rs1,
            rs2,
            imm: imm_s,
        },
        0x13 => {
            let shamt = (w >> 20) & 63;
            let hi6 = w >> 26;
            let f = match f3 {
                0 => AluI::Addi,
                2 => AluI::Slti,
                3 => AluI::Sltiu,
                4 => AluI::Xori,
                6 => AluI::Ori,
                7 => AluI::Andi,
                1 if hi6 == 0 => AluI::Slli,
                5 if hi6 == 0 => AluI::Srli,
                5 if hi6 == 0x10 => AluI::Srai,
                _ => return Op::Invalid,
            };
            let imm = if matches!(f3, 1 | 5) {
                shamt as i64
            } else {
                imm_i
            };
            Op::OpImm { f, rd, rs1, imm }
        }
        0x1b => {
            let shamt = ((w >> 20) & 31) as i64;
            let (f, imm) = match (f3, f7) {
                (0, _) => (AluI::Addiw, imm_i),
                (1, 0) => (AluI::Slliw, shamt),
                (5, 0) => (AluI::Srliw, shamt),
                (5, 0x20) => (AluI::Sraiw, shamt),
                _ => return Op::Invalid,
            };
            Op::OpImm { f, rd, rs1, imm }
        }
        0x33 => {
            let f = match (f7, f3) {
                (0, 0) => Alu::Add,
                (0x20, 0) => Alu::Sub,
                (0, 1) => Alu::Sll,
                (0, 2) => Alu::Slt,
                (0, 3) => Alu::Sltu,
                (0, 4) => Alu::Xor,
                (0, 5) => Alu::Srl,
                (0x20, 5) => Alu::Sra,
                (0, 6) => Alu::Or,
                (0, 7) => Alu::And,
                (1, 0) => Alu::Mul,
                (1, 1) => Alu::Mulh,
                (1, 2) => Alu::Mulhsu,
                (1, 3) => Alu::Mulhu,
                (1, 4) => Alu::Div,
                (1, 5) => Alu::Divu,
                (1, 6) => Alu::Rem,
                (1, 7) => Alu::Remu,
                _ => return Op::Invalid,
            };
            Op::Alu { f, rd, rs1, rs2 }
        }
        0x3b => {
            let f = match (f7, f3) {
                (0, 0) => Alu::Addw,
                (0x20, 0) => Alu::Subw,
                (0, 1) => Alu::Sllw,
                (0, 5) => Alu::Srlw,
                (0x20, 5) => Alu::Sraw,
                (1, 0) => Alu::Mulw,
                (1, 4) => Alu::Divw,
                (1, 5) => Alu::Divuw,
                (1, 6) => Alu::Remw,
                (1, 7) => Alu::Remuw,
                _ => return Op::Invalid,
            };
            Op::Alu { f, rd, rs1, rs2 }
        }
        0x0f if f3 == 0 => Op::Fence,
        0x73 if w == 0x0000_0073 => Op::Ecall,
        0x73 if w == 0x0010_0073 => Op::Ebreak,
        _ => Op::Invalid,
    }
}
