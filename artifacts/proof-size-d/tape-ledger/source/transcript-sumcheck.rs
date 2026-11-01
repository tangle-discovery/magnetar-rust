    /// digest that `challenge_field256` returns in full.
    pub fn challenge_field(&mut self, dom: u32) -> K {
        let h = self.challenge_hash(b"MAGNETAR-CHAL", dom);
        let mut b = [0u8; 16];
        b.copy_from_slice(&h[..16]);
        K::from_canonical_bytes(b)
    }

    /// 256-bit field challenge (D6 canonical challenge field): the FULL
    /// 32-byte digest of the same MAGNETAR-CHAL construction, interpreted
    /// as an F256 via its canonical serialization. For the same
    /// (dom, state, counter), `challenge_field256(dom).lo` equals
    /// `challenge_field(dom)` — one hash draw, two views; each call burns
    /// one counter tick.
    pub fn challenge_field256(&mut self, dom: u32) -> F256 {
        let h = self.challenge_hash(b"MAGNETAR-CHAL", dom);
        F256::from_canonical_bytes(h)
    }

    /// u32 challenge in [0, n) via rejection sampling on SHA-256 bytes:
    /// each try hashes b"MAGNETAR-U32" || dom_4be || state || u32_be(counter)
    /// (counter++), reads u32 BE from the first 4 bytes and accepts when
    /// val < (u32::MAX/n)*n, returning val % n.
