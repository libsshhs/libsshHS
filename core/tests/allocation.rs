//! new_context reports allocation failure as NULL. A separate process owns this allocator.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static FAIL: Cell<bool> = const { Cell::new(false) };
}
struct Counting;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.with(|c| c.set(c.get() + 1));
        if FAIL.with(Cell::get) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn creation_needs_one_allocation_and_reports_its_failure() {
    COUNT.with(|c| c.set(0));
    let context = sshhs_core::new_context();
    let count = COUNT.with(Cell::get);
    FAIL.with(|f| f.set(true));
    let failed = sshhs_core::new_context();
    FAIL.with(|f| f.set(false));
    assert!(!context.is_null());
    assert_eq!(count, 1);
    assert!(failed.is_null());
    unsafe { sshhs_core::free_context(context) };
}
