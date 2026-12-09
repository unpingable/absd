//! Runtime anonymous-page tests over the real x86-64 VM source and an owned
//! host arena. No CR3, TLB, or hardware execution claim follows.
extern crate std;

mod kernel_lock {
    pub fn assert_current_owner() {
        panic!("global allocator is outside this serial host fixture");
    }
}

#[allow(dead_code)]
#[path = "../src/vm.rs"]
mod vm;

fn main() {
    println!("Run cargo test --example runtime_memory_vm");
}
