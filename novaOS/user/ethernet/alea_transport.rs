// SPDX-License-Identifier: MIT
pub fn isn() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    fn sample() -> Option<u64> {
        use core::arch::x86_64::{__cpuid, _rdrand64_step};
        if __cpuid(1).ecx & (1 << 30) == 0 {
            return None;
        }
        let mut n = 0;
        // Le bit RDRAND est vérifié à chaque admission.
        (unsafe { _rdrand64_step(&mut n) } == 1).then_some(n)
    }
    #[cfg(all(target_arch = "aarch64", not(tcp_rndr_admitted)))]
    fn sample() -> Option<u64> {
        None
    }
    #[cfg(all(target_arch = "aarch64", tcp_rndr_admitted))]
    fn sample() -> Option<u64> {
        // Ce profil de laboratoire est lancé avec le CPU QEMU max et FEAT_RNG.
        // Le constructeur doit refuser un profil Arm qui n'a pas cette propriété.
        let n: u64;
        let ok: u64;
        unsafe {
            core::arch::asm!("mrs {n}, S3_3_C2_C4_0","cset {ok}, ne",n=out(reg)n,ok=out(reg)ok,options(nomem,nostack));
        }
        (ok != 0).then_some(n)
    }
    let a = (0..10).find_map(|_| sample())?;
    let b = (0..10).find_map(|_| sample())?;
    (a != b).then_some((a ^ (b >> 32)) as u32)
}
