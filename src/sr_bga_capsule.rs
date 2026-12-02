// ZEROMANI / ZEROKULL — 0-Relocation SR-BGA Bare-Metal Capsule (8-out-of-16 + Z_7^5 p_n = n * p_res)
#![allow(dead_code)]

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SrBgaTransitVerdict {
    pub valid: u8,
    pub wave_chord_mod7: u8,
    pub orbit_id: u8,
    pub sym_id: u8,
    pub chord_vec: [u8; 5],
}

#[inline(always)]
pub const fn add7_ct(a: u8, b: u8) -> u8 {
    let s = a + b;
    let ge7 = ((s >= 7) as u8).wrapping_neg();
    s - (ge7 & 7)
}

#[inline(always)]
pub const fn sub7_ct(a: u8, b: u8) -> u8 {
    let d = (a as i8) - (b as i8);
    let lt0 = ((d < 0) as u8).wrapping_neg();
    (d as u8).wrapping_add(lt0 & 7)
}

#[inline(always)]
pub const fn mul7_ct(a: u8, b: u8) -> u8 {
    ((a as u16 * b as u16) % 7) as u8
}

/// Генератор 12 симметрий Z_7^5 от канонического вектора g_0 = (1, 4, 1, 1, 1) без .rodata LUT
#[inline(always)]
pub const fn z7_symmetry_gen_pure(sym_id: u8) -> [u8; 5] {
    let reflect = sym_id >= 6;
    let k = if reflect { sym_id - 5 } else { sym_id + 1 };
    let mut g0 = mul7_ct(1, k);
    let g1 = mul7_ct(4, k);
    let g2 = mul7_ct(1, k);
    let g3 = mul7_ct(1, k);
    let g4 = mul7_ct(1, k);
    if reflect && g0 != 0 {
        g0 = 7 - g0;
    }
    [g0, g1, g2, g3, g4]
}

/// Обратный резонансный импульс в Z_7^5 по формуле пути p_n = n * p_res (mod 7)
#[inline(always)]
pub fn z7_path_unwind_pure(node_id: u16, sym_id: u8, depth: u32) -> [u8; 5] {
    let mut s = [0u8; 5];
    let mut v = node_id;
    s[0] = (v % 7) as u8; v /= 7;
    s[1] = (v % 7) as u8; v /= 7;
    s[2] = (v % 7) as u8; v /= 7;
    s[3] = (v % 7) as u8; v /= 7;
    s[4] = (v % 7) as u8;

    let gen = z7_symmetry_gen_pure(sym_id);
    let n_mod = ((depth % 6) + 1) as u8;
    let mut out = [0u8; 5];
    let mut i = 0;
    while i < 5 {
        let p_n = mul7_ct(gen[i], n_mod);
        out[i] = sub7_ct(s[i], p_n);
        i += 1;
    }
    out
}

/// Проверка строгого 64-байтного кадра SR-BGA (32 x 16-bit слов 8-out-of-16, DC = 50.00%, 0 LUT, 0 relocations)
#[inline(always)]
pub unsafe fn srbga_verify_frame64_pure(
    frame64: *const u64,
    depth: u32,
    verdict_out: *mut SrBgaTransitVerdict,
) -> u32 {
    if frame64.is_null() || verdict_out.is_null() {
        return 1;
    }

    let mut bad_dc = 0u32;
    let mut chord = [0u8; 5];
    let mut first_node = 0u16;
    let mut first_sym = 0u8;

    let mut w_idx = 0usize;
    while w_idx < 8 {
        let qword = core::ptr::read_unaligned(frame64.add(w_idx));
        let mut lane = 0usize;
        while lane < 4 {
            let word16 = ((qword >> (lane * 16)) & 0xFFFF) as u16;
            // Аппаратный вес Хэмминга == 8 (8-out-of-16 DC-balance)
            bad_dc |= word16.count_ones() ^ 8;

            let slot = w_idx * 4 + lane;
            let folded = ((word16 >> 8) ^ (word16 >> 1)) ^ (word16 & 0xFF);
            let node = (folded.wrapping_add(slot as u16)) % 329;
            let sym = ((word16 as usize + slot) % 12) as u8;
            if slot == 0 {
                first_node = node;
                first_sym = sym;
            }
            let u = z7_path_unwind_pure(node, sym, depth);
            let mut d = 0;
            while d < 5 {
                chord[d] = add7_ct(chord[d], u[d]);
                d += 1;
            }
            lane += 1;
        }
        w_idx += 1;
    }

    let sum_mod7 = add7_ct(
        add7_ct(chord[0], chord[1]),
        add7_ct(chord[2], add7_ct(chord[3], chord[4])),
    );

    if bad_dc != 0 {
        core::ptr::write_volatile(
            verdict_out,
            SrBgaTransitVerdict {
                valid: 0,
                wave_chord_mod7: 0,
                orbit_id: 0,
                sym_id: 0,
                chord_vec: [0; 5],
            },
        );
        return 1; // DROP: нарушение DC-balance 8-out-of-16
    }

    core::ptr::write_volatile(
        verdict_out,
        SrBgaTransitVerdict {
            valid: 1,
            wave_chord_mod7: sum_mod7,
            orbit_id: (first_node / 7) as u8,
            sym_id: first_sym,
            chord_vec: chord,
        },
    );
    0 // PASS
}
