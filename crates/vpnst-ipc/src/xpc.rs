//! Request/reply transport over XPC. The system checks the code signature of
//! the peer before any message is delivered.

use crate::MAX_MESSAGE_BYTES;
use block2::{Block, RcBlock};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::Arc;

type Obj = *mut c_void;

const LISTENER: u64 = 1;
const PRIVILEGED: u64 = 2;

#[repr(C)]
struct XpcType {
    _private: [u8; 0],
}

extern "C" {
    static _xpc_type_dictionary: XpcType;
    static _xpc_type_connection: XpcType;
    static _xpc_error_key_description: *const c_char;
    fn xpc_get_type(o: Obj) -> *const XpcType;
    fn xpc_retain(o: Obj) -> Obj;
    fn xpc_release(o: Obj);
    fn xpc_connection_create_mach_service(name: *const c_char, queue: *mut c_void, flags: u64) -> Obj;
    fn xpc_connection_set_event_handler(c: Obj, handler: &Block<dyn Fn(Obj)>);
    fn xpc_connection_resume(c: Obj);
    fn xpc_connection_cancel(c: Obj);
    fn xpc_connection_get_euid(c: Obj) -> libc::uid_t;
    fn xpc_connection_set_peer_code_signing_requirement(c: Obj, req: *const c_char) -> c_int;
    fn xpc_connection_send_message(c: Obj, m: Obj);
    fn xpc_connection_send_message_with_reply_sync(c: Obj, m: Obj) -> Obj;
    fn xpc_dictionary_create(keys: *const c_void, values: *const c_void, count: usize) -> Obj;
    fn xpc_dictionary_create_reply(m: Obj) -> Obj;
    fn xpc_dictionary_get_data(m: Obj, key: *const c_char, len: *mut usize) -> *const c_void;
    fn xpc_dictionary_set_data(m: Obj, key: *const c_char, bytes: *const c_void, len: usize);
    fn xpc_dictionary_get_string(m: Obj, key: *const c_char) -> *const c_char;
}

const PAYLOAD: &CStr = c"payload";

/// An owned reference to an XPC object.
struct Owned(Obj);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: we own one reference.
        unsafe { xpc_release(self.0) }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum XpcError {
    #[error("The code signing requirement is not valid")]
    Requirement,
    #[error("The service name is not valid")]
    Name,
    #[error("The helper is not reachable: {0}")]
    Unreachable(String),
}

unsafe fn is_type(o: Obj, t: &XpcType) -> bool {
    std::ptr::eq(xpc_get_type(o), t)
}

unsafe fn payload(m: Obj) -> Option<Vec<u8>> {
    let mut len = 0usize;
    let p = xpc_dictionary_get_data(m, PAYLOAD.as_ptr(), &mut len);
    if p.is_null() || len > MAX_MESSAGE_BYTES {
        return None;
    }
    Some(std::slice::from_raw_parts(p.cast::<u8>(), len).to_vec())
}

unsafe fn require(c: Obj, requirement: Option<&CStr>) -> Result<(), XpcError> {
    match requirement {
        Some(r) if xpc_connection_set_peer_code_signing_requirement(c, r.as_ptr()) != 0 => {
            Err(XpcError::Requirement)
        }
        _ => Ok(()),
    }
}

/// Starts a listener. `handler` receives the caller's user ID and the request
/// bytes, and returns the reply bytes. `requirement` may be `None` only in
/// development builds.
pub fn listen<F>(name: &str, requirement: Option<&str>, handler: F) -> Result<(), XpcError>
where
    F: Fn(u32, &[u8]) -> Vec<u8> + Send + Sync + 'static,
{
    let name = CString::new(name).map_err(|_| XpcError::Name)?;
    let requirement =
        requirement.map(CString::new).transpose().map_err(|_| XpcError::Requirement)?;
    let handler = Arc::new(handler);
    // SAFETY: XPC copies the blocks and keeps them alive for the connection.
    unsafe {
        let listener =
            xpc_connection_create_mach_service(name.as_ptr(), std::ptr::null_mut(), LISTENER);
        let on_peer = RcBlock::new(move |peer: Obj| {
            if !is_type(peer, &_xpc_type_connection) {
                return;
            }
            // Without this check the peer must not be served, so refuse it.
            if require(peer, requirement.as_deref()).is_err() {
                xpc_connection_set_event_handler(peer, &RcBlock::new(|_: Obj| {}));
                xpc_connection_resume(peer);
                xpc_connection_cancel(peer);
                return;
            }
            let handler = handler.clone();
            let conn = peer as usize;
            let on_message = RcBlock::new(move |m: Obj| {
                if !is_type(m, &_xpc_type_dictionary) {
                    return; // The peer went away or failed the signature check.
                }
                let conn = conn as Obj;
                let Some(request) = payload(m) else { return };
                let answer = handler(xpc_connection_get_euid(conn), &request);
                let reply = xpc_dictionary_create_reply(m);
                if !reply.is_null() {
                    let reply = Owned(reply);
                    xpc_dictionary_set_data(
                        reply.0,
                        PAYLOAD.as_ptr(),
                        answer.as_ptr().cast(),
                        answer.len(),
                    );
                    xpc_connection_send_message(conn, reply.0);
                }
            });
            xpc_connection_set_event_handler(peer, &on_message);
            xpc_connection_resume(peer);
        });
        xpc_connection_set_event_handler(listener, &on_peer);
        xpc_connection_resume(listener);
        // Listens until the process ends, so this reference is kept on purpose.
        xpc_retain(listener);
    }
    Ok(())
}

/// Sends one request and waits for the reply. Blocks, so call it off the UI thread.
pub fn call(
    name: &str,
    system_service: bool,
    requirement: Option<&str>,
    request: &[u8],
) -> Result<Vec<u8>, XpcError> {
    let name = CString::new(name).map_err(|_| XpcError::Name)?;
    let requirement =
        requirement.map(CString::new).transpose().map_err(|_| XpcError::Requirement)?;
    let flags = if system_service { PRIVILEGED } else { 0 };
    // SAFETY: every object is released by `Owned`, and the reply data is copied.
    unsafe {
        let conn =
            Owned(xpc_connection_create_mach_service(name.as_ptr(), std::ptr::null_mut(), flags));
        xpc_connection_set_event_handler(conn.0, &RcBlock::new(|_: Obj| {}));
        let checked = require(conn.0, requirement.as_deref());
        xpc_connection_resume(conn.0);
        if let Err(e) = checked {
            xpc_connection_cancel(conn.0);
            return Err(e);
        }
        let msg = Owned(xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0));
        xpc_dictionary_set_data(msg.0, PAYLOAD.as_ptr(), request.as_ptr().cast(), request.len());
        let reply = Owned(xpc_connection_send_message_with_reply_sync(conn.0, msg.0));
        let result = if is_type(reply.0, &_xpc_type_dictionary) {
            payload(reply.0).ok_or_else(|| XpcError::Unreachable("empty reply".into()))
        } else {
            let d = xpc_dictionary_get_string(reply.0, _xpc_error_key_description);
            let text = if d.is_null() {
                "unknown error".into()
            } else {
                CStr::from_ptr(d).to_string_lossy().into_owned()
            };
            Err(XpcError::Unreachable(text))
        };
        xpc_connection_cancel(conn.0);
        result
    }
}
