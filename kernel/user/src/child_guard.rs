use crate::{Child, wait_timeout};

pub struct ChildGuard(Child);

impl ChildGuard {
    pub fn new(child: Child) -> Self {
        Self(child)
    }

    pub fn set_lifecycle(&mut self, child: Child) {
        self.0 = child;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = crate::kill(self.0);
        let _ = wait_timeout(Some(self.0), 200_000);
    }
}
