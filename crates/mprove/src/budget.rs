//! The requested RV64I instruction ceiling, independent of virtual/padded rows.

#[derive(Clone, Copy, Debug)]
pub struct CycleBudget(u32);

impl CycleBudget {
    pub fn new(requested: u64) -> Result<Self, String> {
        let n = u32::try_from(requested).map_err(|_| "--cycles exceeds u32 range")?;
        if n == 0 {
            return Err("--cycles must be a positive integer".into());
        }
        Ok(Self(n))
    }

    pub fn requested(self) -> u32 {
        self.0
    }

    pub fn check_retired(self, retired: u32) -> Result<(), String> {
        if retired == 0 || retired > self.0 {
            return Err(format!(
                "guest retired {retired} instructions; requested --cycles {}",
                self.0
            ));
        }
        Ok(())
    }

    pub fn check_requested(self, claimed: u32) -> Result<(), String> {
        if claimed != self.0 {
            return Err(format!(
                "proof requested --cycles {claimed}; verifier requested {}",
                self.0
            ));
        }
        Ok(())
    }
}
