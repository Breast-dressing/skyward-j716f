//! The older kind of key service: a HIDL Keymaster 4.1 service, reached
//! through the small C ABI bridge built from `j716f/keymaster-hidl.cpp`.
//!
//! Some phones (this tablet's vendor among them) never received an AIDL
//! KeyMint service.  Android's own Keystore2 hides that with its km_compat
//! layer; Skyward talks to the HIDL service directly, applying the same
//! 8-byte key-blob prefix and KeyMint-to-Keymaster parameter translation.
//! The bridge handles the HIDL wire work; this file only loads it and
//! carries the few operations data decryption needs.

use crate::token::Token;
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

const BRIDGE: &str = "/system/lib64/libj716f_keymaster_hidl.so";
const ERROR_BYTES: usize = 512;

/// One authentication note in the layout of the bridge's C ABI.
#[repr(C)]
struct Note {
    present: u32,
    challenge: u64,
    user: u64,
    authenticator: u64,
    kind: u32,
    when: u64,
    mac: *const u8,
    mac_len: usize,
}

type Probe = unsafe extern "C" fn(*mut c_char, usize) -> c_int;
type GcmDecrypt = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const Note,
    *mut *mut u8,
    *mut usize,
    *mut c_char,
    usize,
) -> c_int;
type Ephemeral = unsafe extern "C" fn(
    *const u8,
    usize,
    *mut *mut u8,
    *mut usize,
    *mut c_char,
    usize,
) -> c_int;
type Usable = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *mut c_char,
    usize,
) -> c_int;
type Free = unsafe extern "C" fn(*mut c_void);

/// A loaded bridge and the service behind it.
pub struct HidlKeyMint {
    library: *mut c_void,
    gcm_decrypt: GcmDecrypt,
    ephemeral: Ephemeral,
    usable: Usable,
    free: Free,
}

impl HidlKeyMint {
    pub fn open() -> Result<HidlKeyMint> {
        let path = CString::new(BRIDGE).context("the bridge's path has a NUL")?;
        // SAFETY: the path is a valid NUL-terminated string and the loader
        // owns the handle returned until the matching dlclose.
        let library = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if library.is_null() {
            bail!("HIDL Keymaster bridge {BRIDGE} could not be loaded: {}", loader_error());
        }
        let probe: Probe = match unsafe { symbol(library, "j716f_keymaster_hidl_probe") } {
            Ok(symbol) => symbol,
            Err(e) => {
                unsafe { libc::dlclose(library) };
                return Err(e);
            }
        };
        let mut err = [0 as c_char; ERROR_BYTES];
        // SAFETY: the function pointer and the buffer are valid for the call.
        if unsafe { probe(err.as_mut_ptr(), err.len()) } != 0 {
            let message = message(&err);
            unsafe { libc::dlclose(library) };
            bail!("HIDL Keymaster service is not reachable: {message}");
        }
        let loaded = (|| -> Result<HidlKeyMint> {
            let gcm_decrypt = unsafe { symbol(library, "j716f_keymaster_hidl_gcm_decrypt")? };
            let ephemeral = unsafe { symbol(library, "j716f_keymaster_hidl_ephemeral")? };
            let usable = unsafe { symbol(library, "j716f_keymaster_hidl_usable")? };
            let free = unsafe { symbol(library, "j716f_keymaster_hidl_free")? };
            Ok(HidlKeyMint { library, gcm_decrypt, ephemeral, usable, free })
        })();
        if loaded.is_err() {
            unsafe { libc::dlclose(library) };
        }
        loaded
    }

    fn note(note: Option<&Token>) -> Option<Note> {
        note.map(|note| Note {
            present: 1,
            challenge: note.challenge as u64,
            user: note.user as u64,
            authenticator: note.authenticator as u64,
            kind: note.kind as u32,
            when: note.when as u64,
            mac: note.mac.as_ptr(),
            mac_len: note.mac.len(),
        })
    }

    fn take(&self, out: *mut u8, len: usize) -> Vec<u8> {
        if out.is_null() {
            return Vec::new();
        }
        // SAFETY: the bridge allocated `len` bytes and hands ownership over.
        let bytes = unsafe { std::slice::from_raw_parts(out, len) }.to_vec();
        // SAFETY: `out` came from the bridge and is not used afterwards.
        unsafe { (self.free)(out.cast()) };
        bytes
    }

    pub fn gcm_decrypt(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], body: &[u8], note: Option<&Token>) -> Result<Vec<u8>> {
        let note = Self::note(note);
        let mut out: *mut u8 = ptr::null_mut();
        let mut out_len = 0usize;
        let mut err = [0 as c_char; ERROR_BYTES];
        let code = unsafe {
            (self.gcm_decrypt)(
                key_blob.as_ptr(),
                key_blob.len(),
                app_id.as_ptr(),
                app_id.len(),
                nonce.as_ptr(),
                nonce.len(),
                body.as_ptr(),
                body.len(),
                note.as_ref().map_or(ptr::null(), |note| note as *const Note),
                &mut out,
                &mut out_len,
                err.as_mut_ptr(),
                err.len(),
            )
        };
        if code != 0 {
            bail!("HIDL Keymaster could not decrypt the key: {}", message(&err));
        }
        Ok(self.take(out, out_len))
    }

    pub fn ephemeral_storage_key(&self, key: &[u8]) -> Result<Vec<u8>> {
        let mut out: *mut u8 = ptr::null_mut();
        let mut out_len = 0usize;
        let mut err = [0 as c_char; ERROR_BYTES];
        let code = unsafe { (self.ephemeral)(key.as_ptr(), key.len(), &mut out, &mut out_len, err.as_mut_ptr(), err.len()) };
        if code != 0 {
            bail!("HIDL Keymaster could not make the storage key ephemeral: {}", message(&err));
        }
        Ok(self.take(out, out_len))
    }

    pub fn usable(&self, key_blob: &[u8], app_id: &[u8]) -> Result<()> {
        let mut err = [0 as c_char; ERROR_BYTES];
        let code = unsafe { (self.usable)(key_blob.as_ptr(), key_blob.len(), app_id.as_ptr(), app_id.len(), err.as_mut_ptr(), err.len()) };
        if code != 0 {
            bail!("HIDL Keymaster refused the key: {}", message(&err));
        }
        Ok(())
    }
}

impl Drop for HidlKeyMint {
    fn drop(&mut self) {
        // SAFETY: the handle came from dlopen and is closed once here.
        unsafe { libc::dlclose(self.library) };
    }
}

/// Load the bridge once for a `KeyMint` alternate backend.  Each call opens
/// its own handle; dropping the backend closes it.
fn symbol<T>(library: *mut c_void, name: &str) -> Result<T> {
    let name = CString::new(name).context("a bridge symbol name has a NUL")?;
    // SAFETY: the handle is valid and dlsym only reads the name.
    let pointer = unsafe { libc::dlsym(library, name.as_ptr()) };
    if pointer.is_null() {
        bail!("the HIDL Keymaster bridge has no {}: {}", name.to_string_lossy(), loader_error());
    }
    // SAFETY: only symbols with the declared C ABI are requested.
    Ok(unsafe { std::mem::transmute_copy(&pointer) })
}

fn loader_error() -> String {
    // SAFETY: dlerror returns either NULL or a NUL-terminated string.
    unsafe {
        let error = libc::dlerror();
        if error.is_null() {
            "no loader detail".into()
        } else {
            CStr::from_ptr(error).to_string_lossy().into_owned()
        }
    }
}

fn message(buf: &[c_char; ERROR_BYTES]) -> String {
    // SAFETY: the buffer is NUL-terminated by the bridge and lives here.
    unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned()
}
