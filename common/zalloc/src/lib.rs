#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![no_std]

use core::{
  ptr::NonNull,
  alloc::{Layout, AllocError, Allocator, GlobalAlloc},
  slice,
};

use zeroize::Zeroize as _;

/// An allocator which zeroizes all memory on deallocation.
///
/// This will only zeroize the memory corresponding to the pointer and the associated
/// [`Layout::size`]. This _assumes_ the underlying allocator will never inspect memory being
/// deallocated _except_ as outside of this layout.
pub struct ZeroizingAlloc<A>(A);

impl<A> ZeroizingAlloc<A> {
  /// Wrap an existing allocator into one which zeroizes memory before deallocating.
  pub const fn wrap(allocator: A) -> Self {
    Self(allocator)
  }
}

unsafe impl<A: Allocator> Allocator for ZeroizingAlloc<A> {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let memory = self.0.allocate(layout)?;

    /*
      [`Allocator::allocate`] MAY return more memory than requested. Then,
      [`Allocator::deallocate`] requires that the layout deallocated with be of any size between
      the size of the layout allocated with _and the size of the memory actually allocated_.

      We require the size of the layout deallocated with be complete to the entire allocation. To
      enforce this, we always 'allocate' an amount of memory of size exactly equal to the layout
      allocated with. This is by truncating any extra memory, ignoring it.

      Note `slice_from_raw_parts` takes the _amount of elements_, while the size is in _bytes_.
      This works here as this slice's elements are each one byte in size (as they're `u8`).

      SAFETY: `NonNull::<[u8]>` cast to `NonNull::<u8>`

      SAFETY: `<A as Allocator>::allocate` MUST meet the size and alignment guarantees of `layout`,
      so this slice is _at least_ this size.
    */
    // TODO: `NonNull::<[u8]>::as_non_null_ptr`
    Ok(NonNull::slice_from_raw_parts(memory.cast::<u8>(), layout.size()))
  }

  unsafe fn deallocate(&self, mut ptr: NonNull<u8>, layout: Layout) {
    slice::from_raw_parts_mut(ptr.as_mut(), layout.size()).zeroize();
    self.0.deallocate(ptr, layout);
  }
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for ZeroizingAlloc<A> {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    self.0.alloc(layout)
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    slice::from_raw_parts_mut(ptr, layout.size()).zeroize();
    self.0.dealloc(ptr, layout);
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    self.0.alloc_zeroed(layout)
  }
}
