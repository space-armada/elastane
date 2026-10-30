//! Thread-local observation and failure injection at the real database boundaries.

use std::cell::RefCell;
use std::path::Path;

/// The statement is absent for commit and sync boundaries.
pub struct Boundary<'a> {
    pub point: &'static str,
    pub statement: Option<&'a str>,
    pub transaction: bool,
    pub path: Option<&'a Path>,
}

type Observer = Box<dyn FnMut(&Boundary<'_>) -> grafeo::Result<()>>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

/// Keeps concurrent tests independent and removes the observer even when the operation unwinds.
pub fn with_observer<T>(
    observer: impl FnMut(&Boundary<'_>) -> grafeo::Result<()> + 'static,
    operation: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            OBSERVER.with(|slot| *slot.borrow_mut() = None);
        }
    }

    OBSERVER.with(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(slot.is_none(), "nested observer");
        *slot = Some(Box::new(observer));
    });
    let _reset = Reset;
    operation()
}

pub(crate) fn boundary(event: Boundary<'_>) -> grafeo::Result<()> {
    OBSERVER.with(|slot| match slot.borrow_mut().as_mut() {
        Some(observer) => observer(&event),
        None => Ok(()),
    })
}
