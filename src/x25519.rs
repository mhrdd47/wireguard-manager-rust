// Pure-Rust X25519 (RFC 7748), radix-2^51 field arithmetic mod 2^255-19.
// Zero external crates. Used only to derive WireGuard public keys from
// private keys; the data path itself is the Linux kernel WireGuard module.

type Fe = [u64; 5];
const MASK: u64 = (1u64 << 51) - 1;
const P: Fe = [MASK - 18, MASK, MASK, MASK, MASK]; // 2^255-19
const TWO_P: Fe = [(1u64 << 52) - 38, (1u64 << 52) - 2, (1u64 << 52) - 2, (1u64 << 52) - 2, (1u64 << 52) - 2];

fn carry(mut h: Fe) -> Fe {
    for _ in 0..4 {
        let mut c: u128 = 0;
        for i in 0..5 {
            let v = h[i] as u128 + c;
            h[i] = (v & MASK as u128) as u64;
            c = v >> 51;
        }
        h[0] += (c as u64) * 19;
    }
    h
}

fn add(a: &Fe, b: &Fe) -> Fe {
    carry([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
}

fn sub(a: &Fe, b: &Fe) -> Fe {
    carry([
        a[0] + TWO_P[0] - b[0],
        a[1] + TWO_P[1] - b[1],
        a[2] + TWO_P[2] - b[2],
        a[3] + TWO_P[3] - b[3],
        a[4] + TWO_P[4] - b[4],
    ])
}

fn mul(a: &Fe, b: &Fe) -> Fe {
    let mut s = [0u128; 5];
    for i in 0..5 {
        for j in 0..5 {
            let prod = a[i] as u128 * b[j] as u128;
            if i + j < 5 {
                s[i + j] += prod;
            } else {
                s[i + j - 5] += prod * 19;
            }
        }
    }
    // carry-propagate u128 accumulators
    let mut h = [0u64; 5];
    let mut c: u128;
    c = s[0] >> 51; h[0] = (s[0] as u64) & MASK; s[1] += c;
    c = s[1] >> 51; h[1] = (s[1] as u64) & MASK; s[2] += c;
    c = s[2] >> 51; h[2] = (s[2] as u64) & MASK; s[3] += c;
    c = s[3] >> 51; h[3] = (s[3] as u64) & MASK; s[4] += c;
    c = s[4] >> 51; h[4] = (s[4] as u64) & MASK;
    // fold overflow c*19 into h[0] in chunks that cannot overflow u64
    let extra = c * 19;
    h[0] += (extra & MASK as u128) as u64;
    h[1] += ((extra >> 51) & MASK as u128) as u64;
    h[2] += (extra >> 102) as u64;
    carry(h)
}

fn sqr(a: &Fe) -> Fe { mul(a, a) }

fn mul_small(a: &Fe, m: u64) -> Fe {
    let mut s = [0u128; 5];
    for i in 0..5 { s[i] = a[i] as u128 * m as u128; }
    let mut h = [0u64; 5];
    let mut c: u128;
    c = s[0] >> 51; h[0] = (s[0] as u64) & MASK; s[1] += c;
    c = s[1] >> 51; h[1] = (s[1] as u64) & MASK; s[2] += c;
    c = s[2] >> 51; h[2] = (s[2] as u64) & MASK; s[3] += c;
    c = s[3] >> 51; h[3] = (s[3] as u64) & MASK; s[4] += c;
    c = s[4] >> 51; h[4] = (s[4] as u64) & MASK;
    // fold overflow c*19 into h[0] in chunks that cannot overflow u64
    let extra = c * 19;
    h[0] += (extra & MASK as u128) as u64;
    h[1] += ((extra >> 51) & MASK as u128) as u64;
    h[2] += (extra >> 102) as u64;
    carry(h)
}

fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn inv(a: &Fe) -> Fe {
    // exponent p-2 = 2^255 - 21
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb;
    exp[31] = 0x7f;
    let mut r: Fe = [1, 0, 0, 0, 0];
    for i in (0..255).rev() {
        r = sqr(&r);
        let bit = (exp[i / 8] >> (i % 8)) & 1;
        if bit == 1 {
            r = mul(&r, a);
        }
    }
    r
}

fn decode_u(bytes: &[u8; 32]) -> Fe {
    let mut h = [0u64; 5];
    let mut acc: u128 = 0;
    let mut acc_bits = 0u32;
    let mut limb = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        let mut b = byte;
        if idx == 31 { b &= 0x7f; } // mask top bit per RFC 7748
        acc |= (b as u128) << acc_bits;
        acc_bits += 8;
        while acc_bits >= 51 && limb < 5 {
            h[limb] = (acc as u64) & MASK;
            acc >>= 51;
            acc_bits -= 51;
            limb += 1;
        }
    }
    if limb < 5 {
        h[limb] = acc as u64;
    }
    carry(h)
}

fn encode(h_in: &Fe) -> [u8; 32] {
    let mut h = carry(*h_in);
    h = carry(h);
    // conditional subtract p
    let mut ge = true;
    for i in (0..5).rev() {
        if h[i] < P[i] { ge = false; break; }
        if h[i] > P[i] { break; }
    }
    if ge {
        let mut borrow: i128 = 0;
        for i in 0..5 {
            let v = h[i] as i128 - P[i] as i128 - borrow;
            if v < 0 {
                h[i] = (v + (1i128 << 51)) as u64;
                borrow = 1;
            } else {
                h[i] = v as u64;
                borrow = 0;
            }
        }
    }
    let mut out = [0u8; 32];
    let mut acc: u128 = 0;
    let mut acc_bits = 0u32;
    let mut pos = 0usize;
    for i in 0..5 {
        acc |= (h[i] as u128) << acc_bits;
        acc_bits += 51;
        while acc_bits >= 8 && pos < 32 {
            out[pos] = acc as u8;
            acc >>= 8;
            acc_bits -= 8;
            pos += 1;
        }
    }
    if pos < 32 { out[pos] = acc as u8; }
    out
}

pub fn x25519(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 63;
    k[31] |= 64;
    let x1 = decode_u(u_bytes);
    let mut x2: Fe = [1, 0, 0, 0, 0];
    let mut z2: Fe = [0, 0, 0, 0, 0];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0, 0];
    let mut swap: u64 = 0;
    const A24: u64 = 121665;
    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        cswap(&mut x2, &mut x3, swap);
        cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = add(&x2, &z2);
        let aa = sqr(&a);
        let b = sub(&x2, &z2);
        let bb = sqr(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        let da_plus_cb = add(&da, &cb);
        let da_minus_cb = sub(&da, &cb);
        x3 = sqr(&da_plus_cb);
        z3 = mul(&x1, &sqr(&da_minus_cb));
        x2 = mul(&aa, &bb);
        // z2 = E * (AA + a24*E)
        let a24e = mul_small(&e, A24);
        z2 = mul(&e, &add(&aa, &a24e));
    }
    cswap(&mut x2, &mut x3, swap);
    cswap(&mut z2, &mut z3, swap);
    let result = mul(&x2, &inv(&z2));
    encode(&result)
}

pub fn public_from_private(private: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(private, &base)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
    #[test]
    fn field_ops() {
        let mut nine=[0u8;32]; nine[0]=9;
        assert_eq!(encode(&decode_u(&nine)), nine);
        let a=decode_u(&hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        let one: Fe=[1,0,0,0,0];
        assert_eq!(encode(&mul(&a,&one)), hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(encode(&mul(&a,&inv(&a))), {let mut o=[0u8;32]; o[0]=1; o});
        assert_eq!(encode(&sub(&a,&a)), [0u8;32]);
        assert_eq!(encode(&add(&a,&a)), encode(&mul_small(&a,2)));
    }
    #[test]
    fn rfc7748_alice() {
        let privk = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let pubk = public_from_private(&privk);
        assert_eq!(pubk, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    }
}
