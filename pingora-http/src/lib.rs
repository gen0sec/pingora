// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! HTTP header objects that preserve http header cases
//!
//! Although HTTP header names are supposed to be case-insensitive for compatibility, proxies
//! ideally shouldn't alter the HTTP traffic, especially the headers they don't need to read.
//!
//! This crate provide structs and methods to preserve the headers in order to build a transparent
//! proxy.

#![allow(clippy::new_without_default)]

use bytes::BufMut;
use http::header::{AsHeaderName, Entry as HEntry, HeaderName, HeaderValue};
use http::request::Builder as ReqBuilder;
use http::request::Parts as ReqParts;
use http::response::Builder as RespBuilder;
use http::response::Parts as RespParts;
use http::uri::Uri;
use pingora_error::{ErrorType::*, OrErr, Result};
use std::borrow::Cow;
use std::ops::Deref;

pub use http::method::Method;
pub use http::status::StatusCode;
pub use http::version::Version;
pub use http::HeaderMap as HMap;

pub mod authority;
use authority::{raw_target_authority, RawTargetAuthority};

mod case_header_name;
use case_header_name::CaseHeaderName;
pub use case_header_name::IntoCaseHeaderName;

pub mod prelude {
    pub use crate::RequestHeader;
    pub use crate::ResponseHeader;
}

/// HTTP/1 parsing configuration and backend capabilities.
///
/// Byte parsing and backend-specific storage remain implementation details of
/// the parser compatibility layer.
pub mod h1 {
    pub use pingora_http_parser::{
        capabilities as parser_capabilities, Capabilities as ParserCapabilities, HeaderLimit,
        ResponseParserConfig,
    };

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parser_configuration_is_reexported() {
            let _: ParserCapabilities = parser_capabilities();
            let _ = HeaderLimit::default();
            let _ = ResponseParserConfig::default();
        }
    }
}

/* an ordered header map to store the original case of each header name
HMap({
    "foo": ["Foo", "foO", "FoO"]
})
The order how HeaderMap iter over its items is "arbitrary, but consistent".
Hopefully this property makes sure this map of header names always iterates in the
same order of the map of header values.
This idea is inspaired by hyper @nox
*/
type CaseMap = HMap<CaseHeaderName>;

/// The longest case-name list that is scanned linearly. A longer one is promoted to a
/// [`CaseMap`] before any operation that would scan it.
const CASE_LIST_SCAN_MAX: usize = 64;

/// The received spelling of every header name.
///
/// `List` holds one name per item of the value map's `iter()`, in that order. It mirrors how
/// `http` places values: a new value of an existing name goes to the end of that name's run,
/// `insert` keeps the run's position, and `remove` moves the last run into the gap. `Map` is
/// a second `HeaderMap` that `http` keeps in the same order by itself.
#[derive(Debug, Clone)]
enum CaseNames {
    List(Vec<CaseHeaderName>),
    Map(CaseMap),
}

impl CaseNames {
    fn new(size_hint: Option<usize>) -> Self {
        CaseNames::List(Vec::with_capacity(std::cmp::min(
            http_header_map_upper_bound(size_hint),
            CASE_LIST_SCAN_MAX + 1,
        )))
    }

    /// Turn a list that is too long to scan into a map.
    fn promote<T>(&mut self, value_map: &HMap<T>) {
        let CaseNames::List(list) = self else {
            return;
        };
        if list.len() < CASE_LIST_SCAN_MAX {
            return;
        }
        debug_assert_eq!(list.len(), value_map.len());
        let mut map = CaseMap::with_capacity(list.len() + 1);
        for ((name, _), case) in value_map.iter().zip(list.drain(..)) {
            // At most CASE_LIST_SCAN_MAX + 1 entries, far below `http`'s MAX_SIZE.
            let appended = map.try_append(name.clone(), case);
            debug_assert!(appended.is_ok());
        }
        *self = CaseNames::Map(map);
    }

    #[cfg(test)]
    fn force_map<T>(&mut self, value_map: &HMap<T>) {
        if let CaseNames::List(list) = self {
            let mut map = CaseMap::with_capacity(list.len() + 1);
            for ((name, _), case) in value_map.iter().zip(list.drain(..)) {
                map.try_append(name.clone(), case).unwrap();
            }
            *self = CaseNames::Map(map);
        }
    }

    /// The name to write for the `index`-th item of the value map, or `None` if the list does
    /// not hold the key's name there.
    fn case_name_at(&self, index: usize, key: &HeaderName) -> Option<&CaseHeaderName> {
        match self {
            CaseNames::List(list) => list.get(index).filter(|case| is_case_variant(case, key)),
            CaseNames::Map(_) => None,
        }
    }
}

/// Start and end of the run of `name` in `list`. `start == end` if the name is not there.
fn case_run(list: &[CaseHeaderName], name: &[u8]) -> (usize, usize) {
    let is_name = |case: &CaseHeaderName| case.as_slice().eq_ignore_ascii_case(name);
    let Some(start) = list.iter().position(is_name) else {
        return (list.len(), list.len());
    };
    let len = list[start..]
        .iter()
        .take_while(|case| is_name(case))
        .count();
    (start, start + len)
}

/// Mirror `HeaderMap::remove`: the last run takes the place of the removed one.
fn remove_case_run(list: &mut Vec<CaseHeaderName>, name: &[u8]) {
    let (start, end) = case_run(list, name);
    debug_assert!(start < end, "removed name is missing from the case list");
    if start == end {
        return;
    }
    if end == list.len() {
        list.truncate(start);
        return;
    }
    let tail_start = {
        let last = list[list.len() - 1].as_slice();
        list.iter()
            .rposition(|case| !case.as_slice().eq_ignore_ascii_case(last))
            .map_or(0, |i| i + 1)
    };
    debug_assert!(tail_start >= end);
    if tail_start < end {
        return;
    }
    if end - start == list.len() - tail_start {
        for i in 0..end - start {
            list.swap(start + i, tail_start + i);
        }
        list.truncate(tail_start);
    } else {
        let tail: Vec<CaseHeaderName> = list.drain(tail_start..).collect();
        list.splice(start..end, tail);
    }
}

pub enum HeaderNameVariant<'a> {
    Case(&'a CaseHeaderName),
    Titled(&'a str),
}

/// The HTTP request header type.
///
/// This type is similar to [http::request::Parts] but preserves header name case.
/// It also preserves request path even if it is not UTF-8.
///
/// [RequestHeader] implements [Deref] for [http::request::Parts] so it can be used as it in most
/// places. Mutable access to the underlying parts is intentionally not provided because header and
/// URI mutations must use methods on [RequestHeader] to preserve its internal state.
///
/// ```compile_fail
/// use pingora_http::RequestHeader;
///
/// let mut request = RequestHeader::build("GET", b"/", None).unwrap();
/// request.headers.remove("user-agent");
/// ```
#[derive(Debug)]
pub struct RequestHeader {
    base: ReqParts,
    header_name_map: Option<CaseNames>,
    raw_target: RawTarget,
    // whether we send END_STREAM with HEADERS for h2 requests
    send_end_stream: bool,
}

/// How a request-target is stored, and how [`RequestHeader::raw_path`] recovers it.
///
/// Whether the target round-trips through the URI and whether it is valid UTF-8 are two
/// separate questions with only three valid combinations, so they are one value rather
/// than two fields that could disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RawTarget {
    /// The URI round-trips the target, so no separate copy is kept: origin-form,
    /// asterisk-form and query-only targets come back out of it byte-identical, and the
    /// empty target, having no bytes to reproduce, resolves to "/".
    FromUri,
    /// The target is kept verbatim for the wire rather than recovered from the URI, because
    /// the URI is not guaranteed to reproduce it: absolute-form contributes only its path
    /// component. Covers every non-origin-form target, including the authority-form CONNECT
    /// target and opaque or unclassifiable ones, whose bytes the URI happens to hold whole.
    Verbatim(Box<[u8]>),
    /// As [`Self::Verbatim`], but the target is not valid UTF-8, so the URI holds a lossy
    /// rendering of it and [`RequestHeader::raw_path_is_utf8`] reports false.
    Lossy(Box<[u8]>),
}

impl RawTarget {
    /// The stored bytes, or `None` when the URI is the source of truth.
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::FromUri => None,
            Self::Verbatim(target) | Self::Lossy(target) => Some(target.as_ref()),
        }
    }

    /// Whether the target is valid UTF-8, i.e. the URI is not a lossy rendering of it.
    ///
    /// Matched exhaustively: a new variant must state its encoding rather than inherit a
    /// default, because HTTP/2 egress refuses to forward a target this reports as lossy.
    fn is_utf8(&self) -> bool {
        match self {
            Self::FromUri | Self::Verbatim(_) => true,
            Self::Lossy(_) => false,
        }
    }
}

impl AsRef<ReqParts> for RequestHeader {
    fn as_ref(&self) -> &ReqParts {
        &self.base
    }
}

impl Deref for RequestHeader {
    type Target = ReqParts;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl RequestHeader {
    fn new_no_case(size_hint: Option<usize>) -> Self {
        let mut base = ReqBuilder::new().body(()).unwrap().into_parts().0;
        base.headers.reserve(http_header_map_upper_bound(size_hint));
        RequestHeader {
            base,
            header_name_map: None,
            raw_target: RawTarget::FromUri,
            send_end_stream: true,
        }
    }

    /// Create a new [RequestHeader] with the given method and path.
    ///
    /// The `path` can be non UTF-8.
    pub fn build(
        method: impl TryInto<Method>,
        path: &[u8],
        size_hint: Option<usize>,
    ) -> Result<Self> {
        let mut req = Self::build_no_case(method, path, size_hint)?;
        req.header_name_map = Some(CaseNames::new(size_hint));
        Ok(req)
    }

    /// Create a new [RequestHeader] with the given method and path without preserving header case.
    ///
    /// A [RequestHeader] created from this type is more space efficient than those from [Self::build()].
    ///
    /// Use this method if reading from or writing to HTTP/2 sessions where header case doesn't matter anyway.
    pub fn build_no_case(
        method: impl TryInto<Method>,
        path: &[u8],
        size_hint: Option<usize>,
    ) -> Result<Self> {
        let mut req = Self::new_no_case(size_hint);
        req.base.method = method
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid method")?;
        req.set_raw_path(path)?;
        Ok(req)
    }

    /// Append the header name and value to `self`.
    ///
    /// If there are already some headers under the same name, a new value will be added without
    /// any others being removed.
    pub fn append_header(
        &mut self,
        name: impl IntoCaseHeaderName,
        value: impl TryInto<HeaderValue>,
    ) -> Result<bool> {
        let header_value = value
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid value while append")?;
        append_header_value(
            self.header_name_map.as_mut(),
            &mut self.base.headers,
            name,
            header_value,
        )
    }

    /// Insert the header name and value to `self`.
    ///
    /// Different from [Self::append_header()], this method will replace all other existing headers
    /// under the same name (case-insensitive).
    pub fn insert_header(
        &mut self,
        name: impl IntoCaseHeaderName,
        value: impl TryInto<HeaderValue>,
    ) -> Result<()> {
        let header_value = value
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid value while insert")?;
        insert_header_value(
            self.header_name_map.as_mut(),
            &mut self.base.headers,
            name,
            header_value,
        )
    }

    /// Remove all headers under the name
    pub fn remove_header<'a, N: ?Sized>(&mut self, name: &'a N) -> Option<HeaderValue>
    where
        &'a N: 'a + AsHeaderName,
    {
        remove_header(self.header_name_map.as_mut(), &mut self.base.headers, name)
    }

    /// Write the header to the `buf` in HTTP/1.1 wire format.
    ///
    /// The header case will be preserved.
    pub fn header_to_h1_wire(&self, buf: &mut impl BufMut) {
        header_to_h1_wire(self.header_name_map.as_ref(), &self.base.headers, buf)
    }

    /// If case sensitivity is enabled, returns an iterator to iterate over case-sensitive header names and values.
    /// Otherwise returns an empty iterator.
    ///
    /// Headers of the same name are visited in insertion order.
    pub fn case_header_iter(&self) -> impl Iterator<Item = (&CaseHeaderName, &HeaderValue)> + '_ {
        case_header_iter(self.header_name_map.as_ref(), &self.base.headers)
    }

    /// Returns true if the request has case-sensitive headers.
    pub fn has_case(&self) -> bool {
        self.header_name_map.is_some()
    }

    pub fn map<F: FnMut(HeaderNameVariant, &HeaderValue) -> Result<()>>(
        &self,
        mut f: F,
    ) -> Result<()> {
        let key_map = self.header_name_map.as_ref();
        let value_map = &self.base.headers;

        match key_map {
            Some(names @ CaseNames::List(_)) => {
                for (i, (header, val)) in value_map.iter().enumerate() {
                    match names.case_name_at(i, header) {
                        Some(case_header) => f(HeaderNameVariant::Case(case_header), val)?,
                        None => {
                            debug_assert!(false, "case list out of step with the headers");
                            f(HeaderNameVariant::Titled(titled_or_key(header)), val)?;
                        }
                    }
                }
            }
            Some(CaseNames::Map(key_map)) => {
                let iter = key_map.iter().zip(value_map.iter());
                for ((header, case_header), (header2, val)) in iter {
                    if header != header2 {
                        // in case the header iteration order changes in future versions of HMap
                        panic!("header iter mismatch {}, {}", header, header2)
                    }
                    f(HeaderNameVariant::Case(case_header), val)?;
                }
            }
            None => {
                for (header, value) in value_map {
                    let titled_header =
                        case_header_name::titled_header_name_str(header).unwrap_or(header.as_str());
                    f(HeaderNameVariant::Titled(titled_header), value)?;
                }
            }
        }

        Ok(())
    }

    /// Return mutable access to the request extensions.
    pub fn extensions_mut(&mut self) -> &mut http::Extensions {
        &mut self.base.extensions
    }

    /// Set the request method
    pub fn set_method(&mut self, method: Method) {
        self.base.method = method;
    }

    /// Set the request URI
    pub fn set_uri(&mut self, uri: http::Uri) {
        self.base.uri = uri;
        // The Uri is now the sole source of the target, so drop any stored bytes: they
        // would otherwise be used when serializing.
        self.raw_target = RawTarget::FromUri;
    }

    /// Set the request target directly via raw bytes.
    ///
    /// Generally prefer [`Self::set_uri()`] to modify the header's URI if able.
    ///
    /// This API is to allow supporting non UTF-8 cases, and request-targets that are not
    /// in origin-form ([RFC 9112 section 3.2]).
    ///
    /// Origin-form and asterisk-form targets round-trip through the URI. Absolute-form and
    /// the authority-form CONNECT target do not, so they are additionally kept verbatim for
    /// [`Self::raw_path()`]. For those two forms the URI carries only the path component,
    /// which means [`http::Uri::path()`] returns a path rather than a whole URL and
    /// [`http::Uri::authority()`] is left unset.
    ///
    /// Any fragment is dropped: it is not part of the request-target and must not be sent
    /// upstream.
    ///
    /// [RFC 9112 section 3.2]: https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2
    pub fn set_raw_path(&mut self, path: &[u8]) -> Result<()> {
        // Everything is computed before anything is stored: a rejected target must
        // leave the existing one intact.
        let parsed = parse_request_target(path)?;
        self.base.uri = parsed.uri;
        // Origin-form and asterisk-form store RawTarget::FromUri, so a reused header
        // (e.g. a CONNECT mutated into a normal request) cannot serialize a stale
        // target.
        self.raw_target = parsed.raw_target;
        Ok(())
    }

    /// Set whether we send an END_STREAM on H2 request HEADERS if body is empty.
    pub fn set_send_end_stream(&mut self, send_end_stream: bool) {
        self.send_end_stream = send_end_stream;
    }

    /// Returns if we support sending an END_STREAM on H2 request HEADERS if body is empty,
    /// returns None if not H2.
    pub fn send_end_stream(&self) -> Option<bool> {
        if self.base.version != Version::HTTP_2 {
            return None;
        }
        Some(self.send_end_stream)
    }

    /// Return the request target in its raw format, as it should appear on the wire.
    ///
    /// For origin-form and asterisk-form this is the path and query. For absolute-form and
    /// the authority-form CONNECT target it is the whole target as received, less any
    /// fragment.
    ///
    /// Non-UTF8 is supported; [`Self::raw_path_is_utf8()`] reports whether these bytes are
    /// valid UTF-8 or were replaced lossily in the URI.
    pub fn raw_path(&self) -> &[u8] {
        self.raw_target.bytes().unwrap_or_else(|| {
            self.base
                .uri
                .path_and_query()
                .map(|path| path.as_str().as_bytes())
                .or_else(|| {
                    self.base
                        .uri
                        .authority()
                        .map(|authority| authority.as_str().as_bytes())
                })
                .unwrap_or_default()
        })
    }

    /// Whether [`Self::raw_path`] is valid UTF-8 without lossy replacement.
    pub fn raw_path_is_utf8(&self) -> bool {
        self.raw_target.is_utf8()
    }

    /// Return the file extension of the path
    pub fn uri_file_extension(&self) -> Option<&str> {
        // get everything after the last '.' in path
        let (_, ext) = self
            .uri
            .path_and_query()
            .and_then(|pq| pq.path().rsplit_once('.'))?;
        Some(ext)
    }

    /// Set http version
    pub fn set_version(&mut self, version: Version) {
        self.base.version = version;
    }

    /// Clone `self` into [http::request::Parts].
    ///
    /// [ReqParts] has nowhere to keep a request-target that does not round-trip through the
    /// URI, so an absolute-form or CONNECT target does not survive the conversion:
    /// rebuilding a [RequestHeader] from the result serializes the URI's origin-form path
    /// instead of the original bytes. [Clone] keeps it; [Self::set_raw_path()] restores it.
    pub fn as_owned_parts(&self) -> ReqParts {
        clone_req_parts(&self.base)
    }
}

impl Clone for RequestHeader {
    fn clone(&self) -> Self {
        Self {
            base: self.as_owned_parts(),
            header_name_map: self.header_name_map.clone(),
            raw_target: self.raw_target.clone(),
            send_end_stream: self.send_end_stream,
        }
    }
}

/// Header case is not recovered, because [ReqParts] keeps none, and neither is a
/// request-target that does not round-trip through the URI: the target is taken from the
/// URI rather than the absolute-form or CONNECT bytes a [RequestHeader] preserves. Set one
/// with [Self::set_raw_path()].
impl From<ReqParts> for RequestHeader {
    fn from(parts: ReqParts) -> RequestHeader {
        Self {
            base: parts,
            header_name_map: None,
            // The Uri is the only target available here, so it is the one that serializes.
            raw_target: RawTarget::FromUri,
            send_end_stream: true,
        }
    }
}

impl From<RequestHeader> for ReqParts {
    fn from(resp: RequestHeader) -> ReqParts {
        resp.base
    }
}

/// The HTTP response header type.
///
/// This type is similar to [http::response::Parts] but preserves header name case.
/// [ResponseHeader] implements [Deref] for [http::response::Parts] so it can be used as it in most
/// places. Mutable access to the underlying parts is intentionally not provided because header
/// mutations must use methods on [ResponseHeader] to preserve its internal state.
///
/// ```compile_fail
/// use pingora_http::ResponseHeader;
///
/// let mut response = ResponseHeader::build(200, None).unwrap();
/// response.headers.remove("server");
/// ```
#[derive(Debug)]
pub struct ResponseHeader {
    base: RespParts,
    // an ordered header map to store the original case of each header name
    header_name_map: Option<CaseNames>,
    // the reason phrase of the response, if unset, a default one will be used
    reason_phrase: Option<String>,
}

impl AsRef<RespParts> for ResponseHeader {
    fn as_ref(&self) -> &RespParts {
        &self.base
    }
}

impl Deref for ResponseHeader {
    type Target = RespParts;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl Clone for ResponseHeader {
    fn clone(&self) -> Self {
        Self {
            base: self.as_owned_parts(),
            header_name_map: self.header_name_map.clone(),
            reason_phrase: self.reason_phrase.clone(),
        }
    }
}

// The `ResponseHeader` will be the no case variant, because `RespParts` keeps no header case
impl From<RespParts> for ResponseHeader {
    fn from(parts: RespParts) -> ResponseHeader {
        Self {
            base: parts,
            header_name_map: None,
            reason_phrase: None,
        }
    }
}

impl From<ResponseHeader> for RespParts {
    fn from(resp: ResponseHeader) -> RespParts {
        resp.base
    }
}

impl From<Box<ResponseHeader>> for Box<RespParts> {
    fn from(resp: Box<ResponseHeader>) -> Box<RespParts> {
        Box::new(resp.base)
    }
}

impl ResponseHeader {
    fn new(size_hint: Option<usize>) -> Self {
        let mut resp_header = Self::new_no_case(size_hint);
        resp_header.header_name_map = Some(CaseNames::new(size_hint));
        resp_header
    }

    fn new_no_case(size_hint: Option<usize>) -> Self {
        let mut base = RespBuilder::new().body(()).unwrap().into_parts().0;
        base.headers.reserve(http_header_map_upper_bound(size_hint));
        ResponseHeader {
            base,
            header_name_map: None,
            reason_phrase: None,
        }
    }

    /// Create a new [ResponseHeader] with the given status code.
    pub fn build(code: impl TryInto<StatusCode>, size_hint: Option<usize>) -> Result<Self> {
        let mut resp = Self::new(size_hint);
        resp.base.status = code
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid status")?;
        Ok(resp)
    }

    /// Create a new [ResponseHeader] with the given status code without preserving header case.
    ///
    /// A [ResponseHeader] created from this type is more space efficient than those from [Self::build()].
    ///
    /// Use this method if reading from or writing to HTTP/2 sessions where header case doesn't matter anyway.
    pub fn build_no_case(code: impl TryInto<StatusCode>, size_hint: Option<usize>) -> Result<Self> {
        let mut resp = Self::new_no_case(size_hint);
        resp.base.status = code
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid status")?;
        Ok(resp)
    }

    /// Append the header name and value to `self`.
    ///
    /// If there are already some headers under the same name, a new value will be added without
    /// any others being removed.
    pub fn append_header(
        &mut self,
        name: impl IntoCaseHeaderName,
        value: impl TryInto<HeaderValue>,
    ) -> Result<bool> {
        let header_value = value
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid value while append")?;
        append_header_value(
            self.header_name_map.as_mut(),
            &mut self.base.headers,
            name,
            header_value,
        )
    }

    /// Insert the header name and value to `self`.
    ///
    /// Different from [Self::append_header()], this method will replace all other existing headers
    /// under the same name (case insensitive).
    pub fn insert_header(
        &mut self,
        name: impl IntoCaseHeaderName,
        value: impl TryInto<HeaderValue>,
    ) -> Result<()> {
        let header_value = value
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid value while insert")?;
        insert_header_value(
            self.header_name_map.as_mut(),
            &mut self.base.headers,
            name,
            header_value,
        )
    }

    /// Remove all headers under the name
    pub fn remove_header<'a, N: ?Sized>(&mut self, name: &'a N) -> Option<HeaderValue>
    where
        &'a N: 'a + AsHeaderName,
    {
        remove_header(self.header_name_map.as_mut(), &mut self.base.headers, name)
    }

    /// Write the header to the `buf` in HTTP/1.1 wire format.
    ///
    /// The header case will be preserved.
    pub fn header_to_h1_wire(&self, buf: &mut impl BufMut) {
        header_to_h1_wire(self.header_name_map.as_ref(), &self.base.headers, buf)
    }

    /// If case sensitivity is enabled, returns an iterator to iterate over case-sensitive header names and values.
    /// Otherwise returns an empty iterator.
    ///
    /// Headers of the same name are visited in insertion order.
    pub fn case_header_iter(&self) -> impl Iterator<Item = (&CaseHeaderName, &HeaderValue)> + '_ {
        case_header_iter(self.header_name_map.as_ref(), &self.base.headers)
    }

    /// Returns true if the response has case-sensitive headers.
    pub fn has_case(&self) -> bool {
        self.header_name_map.is_some()
    }

    pub fn map<F: FnMut(HeaderNameVariant, &HeaderValue) -> Result<()>>(
        &self,
        mut f: F,
    ) -> Result<()> {
        let key_map = self.header_name_map.as_ref();
        let value_map = &self.base.headers;

        match key_map {
            Some(names @ CaseNames::List(_)) => {
                for (i, (header, val)) in value_map.iter().enumerate() {
                    match names.case_name_at(i, header) {
                        Some(case_header) => f(HeaderNameVariant::Case(case_header), val)?,
                        None => {
                            debug_assert!(false, "case list out of step with the headers");
                            f(HeaderNameVariant::Titled(titled_or_key(header)), val)?;
                        }
                    }
                }
            }
            Some(CaseNames::Map(key_map)) => {
                let iter = key_map.iter().zip(value_map.iter());
                for ((header, case_header), (header2, val)) in iter {
                    if header != header2 {
                        // in case the header iteration order changes in future versions of HMap
                        panic!("header iter mismatch {}, {}", header, header2)
                    }
                    f(HeaderNameVariant::Case(case_header), val)?;
                }
            }
            None => {
                for (header, value) in value_map {
                    let titled_header =
                        case_header_name::titled_header_name_str(header).unwrap_or(header.as_str());
                    f(HeaderNameVariant::Titled(titled_header), value)?;
                }
            }
        }

        Ok(())
    }

    /// Return mutable access to the response extensions.
    pub fn extensions_mut(&mut self) -> &mut http::Extensions {
        &mut self.base.extensions
    }

    /// Set the status code
    pub fn set_status(&mut self, status: impl TryInto<StatusCode>) -> Result<()> {
        self.base.status = status
            .try_into()
            .explain_err(InvalidHTTPHeader, |_| "invalid status")?;
        Ok(())
    }

    /// Set the HTTP version
    pub fn set_version(&mut self, version: Version) {
        self.base.version = version
    }

    /// Set the HTTP reason phase. If `None`, a default reason phase will be used
    pub fn set_reason_phrase(&mut self, reason_phrase: Option<&str>) -> Result<()> {
        // No need to allocate memory to store the phrase if it is the default one.
        if reason_phrase == self.base.status.canonical_reason() {
            self.reason_phrase = None;
            return Ok(());
        }

        // TODO: validate it "*( HTAB / SP / VCHAR / obs-text )"
        self.reason_phrase = reason_phrase.map(str::to_string);
        Ok(())
    }

    /// Get the HTTP reason phase. If [Self::set_reason_phrase()] is never called
    /// or set to `None`, a default reason phase will be used
    pub fn get_reason_phrase(&self) -> Option<&str> {
        self.reason_phrase
            .as_deref()
            .or_else(|| self.base.status.canonical_reason())
    }

    /// Clone `self` into [http::response::Parts].
    pub fn as_owned_parts(&self) -> RespParts {
        clone_resp_parts(&self.base)
    }

    /// Helper function to set the HTTP content length on the response header.
    pub fn set_content_length(&mut self, len: usize) -> Result<()> {
        self.insert_header(http::header::CONTENT_LENGTH, len)
    }
}

/// Build a [Uri] carrying only a path-and-query component. `target` is the original
/// request-target, used for error context.
fn path_and_query_uri(path_and_query: &str, target: &str) -> Result<Uri> {
    Uri::builder()
        .path_and_query(path_and_query)
        .build()
        .explain_err(InvalidHTTPHeader, |_| format!("invalid uri {target}"))
}

/// A request-target parsed into the pieces a [RequestHeader] stores.
struct ParsedRequestTarget {
    /// The [Uri] to store, carrying at most a path-and-query component.
    uri: Uri,
    /// How the target is recovered for the wire.
    raw_target: RawTarget,
}

/// Parse a request-target (RFC 9112 §3.2) into the pieces to store on the header.
fn parse_request_target(target: &[u8]) -> Result<ParsedRequestTarget> {
    // A fragment is not part of the request-target (§3.2) and is separated from the URI
    // before dereference (RFC 3986 §3.5), so it must not reach the upstream request-line.
    // `#` is ASCII, so stripping it here rather than after the UTF-8 check applies the
    // same rule to targets that are not valid UTF-8, which are forwarded verbatim. Both
    // authority classifiers terminate at `#` as well, so dropping it cannot change the
    // authority they reconcile against `Host`.
    let target = match target.iter().position(|&byte| byte == b'#') {
        Some(fragment_start) => &target[..fragment_start],
        None => target,
    };

    // Forms the Uri round-trips on its own, so they need no separate copy: origin-form
    // (§3.2.1), asterisk-form (§3.2.4) and query-only targets all come back out of the
    // Uri byte-identical, so anything reaching the wire from them is unchanged. A target
    // the fragment strip left empty is the one exception: it has no bytes to reproduce,
    // and path_and_query() renders it as "/".
    if target.is_empty() || matches!(target.first(), Some(b'/' | b'?')) || target == b"*" {
        return Ok(match std::str::from_utf8(target) {
            Ok(target) => ParsedRequestTarget {
                uri: path_and_query_uri(target, target)?,
                raw_target: RawTarget::FromUri,
            },
            // Put a valid UTF-8 rendering into the Uri for read-only access, and keep the
            // original bytes for the wire.
            Err(_) => {
                let lossy = String::from_utf8_lossy(target);
                ParsedRequestTarget {
                    uri: path_and_query_uri(&lossy, &lossy)?,
                    raw_target: RawTarget::Lossy(target.into()),
                }
            }
        });
    }

    // Absolute-form (§3.2.2) and the authority-form CONNECT target (§3.2.3) are kept
    // verbatim for raw_path(). Which bytes reach the Uri depends on the form: an
    // absolute-form target contributes only its path component, so callers reading
    // uri.path() see a path rather than a whole URL, while a target that carries no
    // absolute-form authority has no such component to isolate and reaches the Uri whole.
    //
    // Scheme and authority are deliberately left off the Uri. The proxy layer
    // reconciles the target's authority against `Host` by parsing these raw bytes;
    // populating uri.authority() here would send that reconciliation down its URI
    // branch instead, rewriting the target on egress.
    //
    // For absolute-form, the authority boundary comes from the same classifier the
    // proxy layer reconciles with, so the path extracted here cannot disagree with the
    // authority validated there. A second parser with its own idea of where the
    // authority ends would let targets like `foo:bar://host/admin` yield a path that
    // was never validated.
    // from_utf8_lossy allocates only to substitute replacement characters, so it borrows
    // exactly when the target is already valid UTF-8.
    let lossy_target = String::from_utf8_lossy(target);
    let uri = match raw_target_authority(target) {
        RawTargetAuthority::Absolute { path_and_query, .. } => {
            // The classifier splits on ASCII delimiters only, so this is a suffix of the
            // target and is lossy exactly when the target is.
            let path_and_query = String::from_utf8_lossy(path_and_query);
            match path_and_query.as_ref() {
                "" => Uri::default(),
                // "http://host?q=1" has no path, but origin-form requires at least "/"
                // (§3.2.1), so anchor the component to the root.
                pq if !pq.starts_with('/') => path_and_query_uri(&format!("/{pq}"), &lossy_target)?,
                pq => path_and_query_uri(pq, &lossy_target)?,
            }
        }
        // No absolute-form authority: authority-form CONNECT (§3.2.3), opaque custom
        // schemes, and ambiguous targets. Storing these as path-and-query depends on how
        // permissive the linked http crate is. Rejection prevents header construction,
        // including every CONNECT, which has no other target form.
        //
        // Anchor the Uri to the root. `raw_target` preserves the bytes for the wire, while
        // rooting prevents an unvalidated target fragment from becoming a path; see the
        // security note above and the `://` cases in
        // test_unclassifiable_targets_are_anchored_to_the_root.
        RawTargetAuthority::None | RawTargetAuthority::AmbiguousAuthority => Uri::default(),
    };
    Ok(ParsedRequestTarget {
        uri,
        raw_target: match lossy_target {
            Cow::Borrowed(_) => RawTarget::Verbatim(target.into()),
            Cow::Owned(_) => RawTarget::Lossy(target.into()),
        },
    })
}

fn clone_req_parts(me: &ReqParts) -> ReqParts {
    let mut parts = ReqBuilder::new()
        .method(me.method.clone())
        .uri(me.uri.clone())
        .version(me.version)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    parts.headers = me.headers.clone();
    parts.extensions = me.extensions.clone();
    parts
}

fn clone_resp_parts(me: &RespParts) -> RespParts {
    let mut parts = RespBuilder::new()
        .status(me.status)
        .version(me.version)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    parts.headers = me.headers.clone();
    parts.extensions = me.extensions.clone();
    parts
}

// This function returns an upper bound on the size of the header map used inside the http crate.
// As of version 0.2, there is a limit of 1 << 15 (32,768) items inside the map. There is an
// assertion against this size inside the crate, so we want to avoid panicking by not exceeding this
// upper bound.
fn http_header_map_upper_bound(size_hint: Option<usize>) -> usize {
    // Even though the crate has 1 << 15 as the max size, calls to `with_capacity` invoke a
    // function that returns the size + size / 3.
    //
    // See https://github.com/hyperium/http/blob/34a9d6bdab027948d6dea3b36d994f9cbaf96f75/src/header/map.rs#L3220
    //
    // Therefore we set our max size to be even lower, so we guarantee ourselves we won't hit that
    // upper bound in the crate. Any way you cut it, 4,096 headers is insane.
    const PINGORA_MAX_HEADER_COUNT: usize = 4096;
    const INIT_HEADER_SIZE: usize = 8;

    // We select the size hint or the max size here, ensuring that we pick a value substantially lower
    // than 1 << 15 with room to grow the header map.
    std::cmp::min(
        size_hint.unwrap_or(INIT_HEADER_SIZE),
        PINGORA_MAX_HEADER_COUNT,
    )
}

#[inline]
fn append_header_value<T>(
    names: Option<&mut CaseNames>,
    value_map: &mut HMap<T>,
    name: impl IntoCaseHeaderName,
    value: T,
) -> Result<bool> {
    let case_header_name = name.into_case_header_name();
    let header_name: HeaderName = case_header_name
        .as_slice()
        .try_into()
        .or_err(InvalidHTTPHeader, "invalid header name")?;
    let Some(names) = names else {
        return value_map.try_append(header_name, value).or_err(
            InvalidHTTPHeader,
            "header value map size overflows MAX_SIZE",
        );
    };
    names.promote(value_map);
    match names {
        CaseNames::Map(name_map) => {
            // store the original case in the map
            // Use the non-panicking `try_append`: the infallible `append` calls
            // `.expect("size overflows MAX_SIZE")` internally, which would abort the
            // process if the case map ever exceeded `http`'s `MAX_SIZE` (1 << 15).
            name_map
                .try_append(header_name.clone(), case_header_name)
                .or_err(InvalidHTTPHeader, "header name map size overflows MAX_SIZE")?;
            // Non-panicking `try_append` for the same reason as the case map above.
            value_map.try_append(header_name, value).or_err(
                InvalidHTTPHeader,
                "header value map size overflows MAX_SIZE",
            )
        }
        CaseNames::List(list) => {
            // A list never holds more than CASE_LIST_SCAN_MAX + 1 names here, so only the
            // value map can reach `http`'s MAX_SIZE, and it fails before the list changes.
            let existed = value_map.try_append(header_name, value).or_err(
                InvalidHTTPHeader,
                "header value map size overflows MAX_SIZE",
            )?;
            if existed {
                // The run is contiguous, so its end is the last match; for a repeated name that is
                // the last entry, and the scan stops at once.
                let end = list
                    .iter()
                    .rposition(|case| {
                        case.as_slice()
                            .eq_ignore_ascii_case(case_header_name.as_slice())
                    })
                    .map(|i| i + 1);
                debug_assert!(end.is_some(), "appended name is missing from the case list");
                list.insert(end.unwrap_or(list.len()), case_header_name);
            } else {
                list.push(case_header_name);
            }
            Ok(existed)
        }
    }
}

#[inline]
fn insert_header_value<T>(
    names: Option<&mut CaseNames>,
    value_map: &mut HMap<T>,
    name: impl IntoCaseHeaderName,
    value: T,
) -> Result<()> {
    let case_header_name = name.into_case_header_name();
    let header_name: HeaderName = case_header_name
        .as_slice()
        .try_into()
        .or_err(InvalidHTTPHeader, "invalid header name")?;
    let Some(names) = names else {
        value_map.insert(header_name, value);
        return Ok(());
    };
    names.promote(value_map);
    match names {
        CaseNames::Map(name_map) => {
            // store the original case in the map
            name_map.insert(header_name.clone(), case_header_name);
            value_map.insert(header_name, value);
        }
        CaseNames::List(list) => {
            if value_map.insert(header_name, value).is_some() {
                let (start, end) = case_run(list, case_header_name.as_slice());
                debug_assert!(start < end, "inserted name is missing from the case list");
                if start < end {
                    list[start] = case_header_name;
                    list.drain(start + 1..end);
                } else {
                    list.push(case_header_name);
                }
            } else {
                list.push(case_header_name);
            }
        }
    }
    Ok(())
}

// the &N here is to avoid clone(). None Copy type like String can impl AsHeaderName
#[inline]
fn remove_header<'a, T, N: ?Sized>(
    names: Option<&mut CaseNames>,
    value_map: &mut HMap<T>,
    name: &'a N,
) -> Option<T>
where
    &'a N: 'a + AsHeaderName,
{
    let Some(names) = names else {
        return value_map.remove(name);
    };
    names.promote(value_map);
    match names {
        CaseNames::Map(name_map) => {
            let removed = value_map.remove(name);
            if removed.is_some() {
                name_map.remove(name);
            }
            removed
        }
        CaseNames::List(list) => {
            // A miss stays a single hash lookup. A hit looks the entry up again to get the
            // key, which is the name the list is searched for.
            if !value_map.contains_key(name) {
                return None;
            }
            let Ok(HEntry::Occupied(entry)) = value_map.try_entry(name) else {
                debug_assert!(false, "a present header has no entry");
                return value_map.remove(name);
            };
            let (key, mut values) = entry.remove_entry_mult();
            let first = values.next();
            drop(values);
            remove_case_run(list, key.as_str().as_bytes());
            first
        }
    }
}

/// Build a [`HeaderValue`] from owned bytes, normalizing the value per RFC
/// 9110 section 5.5 and RFC 9112 section 5.2: obs-fold continuations
/// collapse to a single SP, and any stray CR / LF / NUL is replaced with SP.
/// Zero-copy when the input contains no CR/LF/NUL.
///
/// # Precondition
///
/// Input must come from a conformant HTTP/1.1 parser: bytes must satisfy
/// the `field-content` grammar (SP, HTAB, `%x21-7E`, `obs-text` `%x80-FF`),
/// with CR/LF/NUL only appearing as part of an obs-fold or as invalid bytes
/// that this function will replace with SP. All workspace callers satisfy
/// this via httparse.
///
/// # Panics
///
/// Debug builds panic on precondition violation via the sanity check in
/// [`HeaderValue::from_maybe_shared_unchecked`]. Release builds skip the
/// check; invalid input is undefined behavior per the `http` crate.
pub fn header_value_from_raw(raw: impl Into<bytes::Bytes>) -> HeaderValue {
    let normalized = normalize_field_value(raw.into());
    // SAFETY: `normalize_field_value` replaces all CR/LF/NUL with SP; by
    // precondition the remaining bytes pass the `http` crate's `is_valid`
    // byte-set check (other controls except HTAB are not expected here). The
    // crate's documented safety contract names "valid UTF-8", but its
    // internal use of the bytes never relies on UTF-8 in release. Matches
    // long-standing precedent.
    unsafe { HeaderValue::from_maybe_shared_unchecked(normalized) }
}

/// Build a [`HeaderValue`] from a borrowed slice, normalizing obs-fold per
/// RFC 9112 section 5.2. The slice is copied into an owned buffer.
///
/// Precondition and panic behavior are the same as [`header_value_from_raw`].
pub fn header_value_from_slice(raw: &[u8]) -> HeaderValue {
    header_value_from_raw(bytes::Bytes::copy_from_slice(raw))
}

/// Normalize a header field value per RFC 9110 section 5.5 and RFC 9112
/// section 5.2:
///
/// - Each CRLF + WSP obs-fold continuation collapses to a single SP
///   ([RFC 9112 section 5.2]).
/// - Any standalone CR, LF, or NUL (not part of an obs-fold being collapsed)
///   is replaced with a single SP ([RFC 9110 section 5.5]).
/// - Other CTL characters are retained, as RFC 9110 section 5.5 permits.
///
/// Zero-copy when the input contains no CR, LF, or NUL.
/// Example: `b"obs\r\n fold\r\n\t line"` becomes `b"obs fold line"`.
///
/// [RFC 9112 section 5.2]: https://datatracker.ietf.org/doc/html/rfc9112#section-5.2
/// [RFC 9110 section 5.5]: https://datatracker.ietf.org/doc/html/rfc9110#section-5.5
fn normalize_field_value(raw: bytes::Bytes) -> bytes::Bytes {
    // Fast path: no CR/LF/NUL, nothing to do.
    if !raw.iter().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return raw;
    }

    // No LF means no obs-fold (which requires CRLF). Replace each stray CR
    // or NUL with SP per RFC 9110 section 5.5.
    let Some(first_nl) = raw.iter().position(|b| *b == b'\n') else {
        let replaced: Vec<u8> = raw
            .iter()
            .map(|&b| if matches!(b, b'\r' | b'\0') { b' ' } else { b })
            .collect();
        return bytes::Bytes::from(replaced);
    };

    // Mid-segment CRs (and NULs) — which boundary trimming can't reach because
    // they're not at a segment boundary — are replaced with SP at copy time
    // per RFC 9110 section 5.5. Empty continuations contribute no SP, so
    // leading/trailing newlines don't introduce spurious whitespace.
    fn push_with_replacement(dst: &mut Vec<u8>, src: &[u8]) {
        dst.extend(
            src.iter()
                .map(|&b| if matches!(b, b'\r' | b'\0') { b' ' } else { b }),
        );
    }

    // Trim ASCII whitespace at segment boundaries (we split on `\n`) so the
    // trailing `\r` of each CRLF is absorbed into the obs-fold collapse along
    // with the fold's SP/HTAB run.
    let head = raw[..first_nl].trim_ascii_end();
    let mut unfolded = Vec::with_capacity(raw.len());
    push_with_replacement(&mut unfolded, head);
    for line in raw[first_nl + 1..].split(|b| *b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if !unfolded.is_empty() {
            unfolded.push(b' ');
        }
        push_with_replacement(&mut unfolded, line);
    }
    bytes::Bytes::from(unfolded)
}

/// Whether `case` spells `key` in some letter case.
#[inline]
fn is_case_variant(case: &CaseHeaderName, key: &HeaderName) -> bool {
    same_name_ignoring_case(case.as_slice(), key.as_str().as_bytes())
}

/// `case.eq_ignore_ascii_case(key)` for a `key` that is already lowercase, as a `HeaderName` is.
/// It lowers eight bytes at a time and has no early exit, because a per-byte compare costs more
/// than everything else in writing a header.
#[inline]
fn same_name_ignoring_case(case: &[u8], key: &[u8]) -> bool {
    #[inline]
    fn lower(word: u64) -> u64 {
        const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
        const HIGH: u64 = 0x8080_8080_8080_8080;
        let x = word & LOW7;
        // A byte's high bit is set when it is at least b'A', and when it is at least b'['.
        let at_least_a = x + 0x3f3f_3f3f_3f3f_3f3f;
        let past_z = x + 0x2525_2525_2525_2525;
        word | ((at_least_a & !past_z & HIGH) >> 2)
    }
    #[inline]
    fn same8(case: &[u8], key: &[u8]) -> bool {
        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        lower(word(case)) == word(key)
    }

    let len = case.len();
    if len != key.len() {
        return false;
    }
    if len >= 8 {
        // The last word may overlap the one before it, so no byte is left over.
        let mut same = same8(&case[len - 8..], &key[len - 8..]);
        for (c, k) in case.chunks_exact(8).zip(key.chunks_exact(8)) {
            same &= same8(c, k);
        }
        same
    } else if len >= 4 {
        let word = |b: &[u8]| u64::from(u32::from_le_bytes(b.try_into().unwrap()));
        (lower(word(&case[..4])) == word(&key[..4]))
            & (lower(word(&case[len - 4..])) == word(&key[len - 4..]))
    } else {
        case.iter()
            .zip(key)
            .fold(true, |same, (c, k)| same & (c.to_ascii_lowercase() == *k))
    }
}

fn titled_or_key(header: &HeaderName) -> &str {
    case_header_name::titled_header_name_str(header).unwrap_or(header.as_str())
}

#[inline]
fn header_to_h1_wire(names: Option<&CaseNames>, value_map: &HMap, buf: &mut impl BufMut) {
    const CRLF: &[u8; 2] = b"\r\n";
    const HEADER_KV_DELIMITER: &[u8; 2] = b": ";

    match names {
        Some(CaseNames::List(list)) => {
            let mut cases = list.iter();
            for (header, val) in value_map.iter() {
                match cases.next().filter(|case| is_case_variant(case, header)) {
                    Some(case_header) => buf.put_slice(case_header.as_slice()),
                    None => {
                        debug_assert!(false, "case list out of step with the headers");
                        buf.put_slice(titled_or_key(header).as_bytes());
                    }
                }
                buf.put_slice(HEADER_KV_DELIMITER);
                buf.put_slice(val.as_ref());
                buf.put_slice(CRLF);
            }
        }
        Some(names @ CaseNames::Map(_)) => {
            case_header_iter(Some(names), value_map).for_each(|(case_header, val)| {
                buf.put_slice(case_header.as_slice());
                buf.put_slice(HEADER_KV_DELIMITER);
                buf.put_slice(val.as_ref());
                buf.put_slice(CRLF);
            });
        }
        None => {
            for (header, value) in value_map {
                buf.put_slice(titled_or_key(header).as_bytes());
                buf.put_slice(HEADER_KV_DELIMITER);
                buf.put_slice(value.as_ref());
                buf.put_slice(CRLF);
            }
        }
    }
}

/// The case-name iterator of either storage, zipped with the value map.
enum CaseIter<'a> {
    List(std::iter::Zip<std::slice::Iter<'a, CaseHeaderName>, http::header::Iter<'a, HeaderValue>>),
    Map(
        std::iter::Zip<http::header::Iter<'a, CaseHeaderName>, http::header::Iter<'a, HeaderValue>>,
    ),
    Empty,
}

impl<'a> Iterator for CaseIter<'a> {
    type Item = (&'a CaseHeaderName, &'a HeaderValue);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            CaseIter::List(iter) => {
                let (case, (header, value)) = iter.next()?;
                debug_assert!(
                    case.as_slice()
                        .eq_ignore_ascii_case(header.as_str().as_bytes()),
                    "case list out of step with the headers"
                );
                Some((case, value))
            }
            CaseIter::Map(iter) => {
                let ((h1, name), (h2, value)) = iter.next()?;
                // in case the header iteration order changes in future versions of HMap
                assert_eq!(h1, h2, "header iter mismatch {}, {}", h1, h2);
                Some((name, value))
            }
            CaseIter::Empty => None,
        }
    }
}

#[inline]
fn case_header_iter<'a>(
    names: Option<&'a CaseNames>,
    value_map: &'a HMap,
) -> impl Iterator<Item = (&'a CaseHeaderName, &'a HeaderValue)> + 'a {
    match names {
        Some(CaseNames::List(list)) => CaseIter::List(list.iter().zip(value_map.iter())),
        Some(CaseNames::Map(name_map)) => CaseIter::Map(name_map.iter().zip(value_map.iter())),
        None => CaseIter::Empty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_map_upper_bound() {
        assert_eq!(8, http_header_map_upper_bound(None));
        assert_eq!(16, http_header_map_upper_bound(Some(16)));
        assert_eq!(4096, http_header_map_upper_bound(Some(7777)));
    }

    #[test]
    fn test_single_header() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("foo", "bar").unwrap();
        req.insert_header("FoO", "Bar").unwrap();
        let mut buf: Vec<u8> = vec![];
        req.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"FoO: Bar\r\n");
        req.case_header_iter().enumerate().for_each(|(i, (k, v))| {
            let name = String::from_utf8_lossy(k.as_slice()).into_owned();
            let value = String::from_utf8_lossy(v.as_ref()).into_owned();
            match i + 1 {
                1 => {
                    assert_eq!(name, "FoO");
                    assert_eq!(value, "Bar");
                }
                _ => panic!("too many headers"),
            }
        });

        let mut resp = ResponseHeader::new(None);
        resp.insert_header("foo", "bar").unwrap();
        resp.insert_header("FoO", "Bar").unwrap();
        let mut buf: Vec<u8> = vec![];
        resp.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"FoO: Bar\r\n");
        resp.case_header_iter().enumerate().for_each(|(i, (k, v))| {
            let name = String::from_utf8_lossy(k.as_slice()).into_owned();
            let value = String::from_utf8_lossy(v.as_ref()).into_owned();
            match i + 1 {
                1 => {
                    assert_eq!(name, "FoO");
                    assert_eq!(value, "Bar");
                }
                _ => panic!("too many headers"),
            }
        });
    }

    #[test]
    fn test_single_header_no_case() {
        let mut req = RequestHeader::new_no_case(None);
        req.insert_header("foo", "bar").unwrap();
        req.insert_header("FoO", "Bar").unwrap();
        let mut buf: Vec<u8> = vec![];
        req.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"foo: Bar\r\n");
        assert!(req.case_header_iter().next().is_none());

        let mut resp = ResponseHeader::new_no_case(None);
        resp.insert_header("foo", "bar").unwrap();
        resp.insert_header("FoO", "Bar").unwrap();
        let mut buf: Vec<u8> = vec![];
        resp.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"foo: Bar\r\n");
        assert!(resp.case_header_iter().next().is_none());
    }

    #[test]
    fn test_multiple_header() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("FoO", "Bar").unwrap();
        req.append_header("fOO", "bar").unwrap();
        req.append_header("BAZ", "baR").unwrap();
        req.append_header(http::header::CONTENT_LENGTH, "0")
            .unwrap();
        req.append_header("a", "b").unwrap();
        req.remove_header("a");
        let mut buf: Vec<u8> = vec![];
        req.header_to_h1_wire(&mut buf);
        assert_eq!(
            buf,
            b"FoO: Bar\r\nfOO: bar\r\nBAZ: baR\r\nContent-Length: 0\r\n"
        );
        req.case_header_iter().enumerate().for_each(|(i, (k, v))| {
            let name = String::from_utf8_lossy(k.as_slice()).into_owned();
            let value = String::from_utf8_lossy(v.as_ref()).into_owned();
            match i + 1 {
                1 => {
                    assert_eq!(name, "FoO");
                    assert_eq!(value, "Bar");
                }
                2 => {
                    assert_eq!(name, "fOO");
                    assert_eq!(value, "bar");
                }
                3 => {
                    assert_eq!(name, "BAZ");
                    assert_eq!(value, "baR");
                }
                4 => {
                    assert_eq!(name, "Content-Length");
                    assert_eq!(value, "0");
                }
                _ => panic!("too many headers"),
            }
        });

        let mut resp = ResponseHeader::new(None);
        resp.append_header("FoO", "Bar").unwrap();
        resp.append_header("fOO", "bar").unwrap();
        resp.append_header("BAZ", "baR").unwrap();
        resp.append_header(http::header::CONTENT_LENGTH, "0")
            .unwrap();
        resp.append_header("a", "b").unwrap();
        resp.remove_header("a");
        let mut buf: Vec<u8> = vec![];
        resp.header_to_h1_wire(&mut buf);
        assert_eq!(
            buf,
            b"FoO: Bar\r\nfOO: bar\r\nBAZ: baR\r\nContent-Length: 0\r\n"
        );
        resp.case_header_iter().enumerate().for_each(|(i, (k, v))| {
            let name = String::from_utf8_lossy(k.as_slice()).into_owned();
            let value = String::from_utf8_lossy(v.as_ref()).into_owned();
            match i + 1 {
                1 => {
                    assert_eq!(name, "FoO");
                    assert_eq!(value, "Bar");
                }
                2 => {
                    assert_eq!(name, "fOO");
                    assert_eq!(value, "bar");
                }
                3 => {
                    assert_eq!(name, "BAZ");
                    assert_eq!(value, "baR");
                }
                4 => {
                    assert_eq!(name, "Content-Length");
                    assert_eq!(value, "0");
                }
                _ => panic!("too many headers"),
            }
        });
    }

    #[test]
    fn test_remove_header_drops_case_name() {
        // removing a header also drops its case-preserved name, keeping names paired with values
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("X-Removed", "gone").unwrap();
        req.append_header("FoO", "Bar").unwrap();
        req.remove_header("x-removed");
        req.append_header("BAZ", "baR").unwrap();
        let mut buf: Vec<u8> = vec![];
        req.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"FoO: Bar\r\nBAZ: baR\r\n");

        let mut resp = ResponseHeader::new(None);
        resp.append_header("X-Removed", "gone").unwrap();
        resp.append_header("FoO", "Bar").unwrap();
        resp.remove_header("x-removed");
        resp.append_header("BAZ", "baR").unwrap();
        let mut buf: Vec<u8> = vec![];
        resp.header_to_h1_wire(&mut buf);
        assert_eq!(buf, b"FoO: Bar\r\nBAZ: baR\r\n");
    }

    fn wire_of_request(req: &RequestHeader) -> Vec<u8> {
        let mut buf: Vec<u8> = vec![];
        req.header_to_h1_wire(&mut buf);
        buf
    }

    fn wire_of_response(resp: &ResponseHeader) -> Vec<u8> {
        let mut buf: Vec<u8> = vec![];
        resp.header_to_h1_wire(&mut buf);
        buf
    }

    #[test]
    fn insert_after_append_replaces_every_case_variant() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("FoO", "1").unwrap();
        req.append_header("fOO", "2").unwrap();
        req.append_header("BAZ", "3").unwrap();
        req.append_header("Foo", "4").unwrap();
        req.insert_header("fOo", "new").unwrap();
        assert_eq!(wire_of_request(&req), b"fOo: new\r\nBAZ: 3\r\n");

        let mut resp = ResponseHeader::new(None);
        resp.append_header("FoO", "1").unwrap();
        resp.append_header("fOO", "2").unwrap();
        resp.append_header("BAZ", "3").unwrap();
        resp.append_header("Foo", "4").unwrap();
        resp.insert_header("fOo", "new").unwrap();
        assert_eq!(wire_of_response(&resp), b"fOo: new\r\nBAZ: 3\r\n");
    }

    #[test]
    fn clone_keeps_header_case_and_order() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("Host", "h").unwrap();
        req.append_header("X-ONE", "1").unwrap();
        req.append_header("x-one", "2").unwrap();
        req.append_header("uSeR-aGeNt", "ua").unwrap();
        let copy = req.clone();
        let expected: &[u8] = b"Host: h\r\nX-ONE: 1\r\nx-one: 2\r\nuSeR-aGeNt: ua\r\n";
        assert_eq!(wire_of_request(&copy), expected);
        assert!(copy.has_case());

        // the copy is independent of the original
        req.remove_header("host");
        req.append_header("Late", "x").unwrap();
        assert_eq!(wire_of_request(&copy), expected);

        let mut resp = ResponseHeader::new(None);
        resp.append_header("Host", "h").unwrap();
        resp.append_header("X-ONE", "1").unwrap();
        resp.append_header("x-one", "2").unwrap();
        resp.append_header("uSeR-aGeNt", "ua").unwrap();
        let copy = resp.clone();
        assert_eq!(wire_of_response(&copy), expected);
        resp.remove_header("host");
        resp.append_header("Late", "x").unwrap();
        assert_eq!(wire_of_response(&copy), expected);
    }

    #[test]
    fn remove_moves_the_last_name_into_the_gap() {
        // HeaderMap removes with swap_remove: the last name, with all of its
        // values, takes the place of the removed one.
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for (n, v) in [
            ("aA", "1"),
            ("bB", "2"),
            ("cC", "3"),
            ("dD", "4"),
            ("DD", "5"),
        ] {
            req.append_header(n, v).unwrap();
        }
        req.remove_header("aa");
        assert_eq!(
            wire_of_request(&req),
            b"dD: 4\r\nDD: 5\r\nbB: 2\r\ncC: 3\r\n"
        );
        req.remove_header("bb");
        assert_eq!(wire_of_request(&req), b"dD: 4\r\nDD: 5\r\ncC: 3\r\n");
        req.remove_header("dd");
        assert_eq!(wire_of_request(&req), b"cC: 3\r\n");

        let mut resp = ResponseHeader::new(None);
        for (n, v) in [
            ("aA", "1"),
            ("bB", "2"),
            ("cC", "3"),
            ("dD", "4"),
            ("DD", "5"),
        ] {
            resp.append_header(n, v).unwrap();
        }
        resp.remove_header("aa");
        assert_eq!(
            wire_of_response(&resp),
            b"dD: 4\r\nDD: 5\r\nbB: 2\r\ncC: 3\r\n"
        );
        resp.remove_header("bb");
        assert_eq!(wire_of_response(&resp), b"dD: 4\r\nDD: 5\r\ncC: 3\r\n");
    }

    #[test]
    fn append_to_an_earlier_name_keeps_values_adjacent() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("Aa", "1").unwrap();
        req.append_header("bB", "2").unwrap();
        req.append_header("aA", "3").unwrap();
        req.append_header("Cc", "4").unwrap();
        req.append_header("AA", "5").unwrap();
        assert_eq!(
            wire_of_request(&req),
            b"Aa: 1\r\naA: 3\r\nAA: 5\r\nbB: 2\r\nCc: 4\r\n"
        );

        let mut resp = ResponseHeader::new(None);
        resp.append_header("Aa", "1").unwrap();
        resp.append_header("bB", "2").unwrap();
        resp.append_header("aA", "3").unwrap();
        resp.append_header("Cc", "4").unwrap();
        resp.append_header("AA", "5").unwrap();
        assert_eq!(
            wire_of_response(&resp),
            b"Aa: 1\r\naA: 3\r\nAA: 5\r\nbB: 2\r\nCc: 4\r\n"
        );
    }

    fn mapped(
        map: impl FnOnce(&mut dyn FnMut(HeaderNameVariant, &HeaderValue) -> Result<()>) -> Result<()>,
    ) -> Vec<(String, String)> {
        let mut out = vec![];
        map(&mut |name, value| {
            let name = match name {
                HeaderNameVariant::Case(n) => {
                    format!("case:{}", String::from_utf8_lossy(n.as_slice()))
                }
                HeaderNameVariant::Titled(n) => format!("titled:{n}"),
            };
            out.push((name, value.to_str().unwrap().to_string()));
            Ok(())
        })
        .unwrap();
        out
    }

    #[test]
    fn map_reports_case_after_mutations() {
        fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        }
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for (n, v) in [
            ("aA", "1"),
            ("bB", "2"),
            ("cC", "3"),
            ("dD", "4"),
            ("Dd", "5"),
        ] {
            req.append_header(n, v).unwrap();
        }
        req.remove_header("aa");
        req.insert_header("CC", "9").unwrap();
        // c sits at the end of the entries, after d: [d, b, c]
        let got = mapped(|f| req.map(|n, v| f(n, v)));
        assert_eq!(
            got,
            pairs(&[
                ("case:dD", "4"),
                ("case:Dd", "5"),
                ("case:bB", "2"),
                ("case:CC", "9")
            ])
        );

        let mut resp = ResponseHeader::new(None);
        for (n, v) in [
            ("aA", "1"),
            ("bB", "2"),
            ("cC", "3"),
            ("dD", "4"),
            ("Dd", "5"),
        ] {
            resp.append_header(n, v).unwrap();
        }
        resp.remove_header("aa");
        resp.insert_header("CC", "9").unwrap();
        assert_eq!(mapped(|f| resp.map(|n, v| f(n, v))), got);

        // without case tracking `map` reports titled or lowercase names
        let mut plain = RequestHeader::new_no_case(None);
        plain.append_header("CONTENT-type", "t").unwrap();
        plain.append_header("X-Foo", "f").unwrap();
        assert_eq!(
            mapped(|f| plain.map(|n, v| f(n, v))),
            pairs(&[("titled:Content-Type", "t"), ("titled:x-foo", "f")])
        );
    }

    /// Request and response headers behind one interface, so one sequence of
    /// operations drives both.
    trait CaseHdr: Clone {
        fn fresh() -> Self;
        fn force_map(&mut self);
        fn is_list(&self) -> bool;
        fn is_map(&self) -> bool;
        fn append(&mut self, name: impl IntoCaseHeaderName, value: &str) -> Result<bool>;
        fn insert(&mut self, name: impl IntoCaseHeaderName, value: &str) -> Result<()>;
        fn remove<'a, N: ?Sized>(&mut self, name: &'a N) -> Option<HeaderValue>
        where
            &'a N: 'a + AsHeaderName;
        fn wire(&self) -> Vec<u8>;
        fn mapped_names(&self) -> Vec<(String, String)>;
        fn case_iter(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
        fn has_case_names(&self) -> bool;
    }

    macro_rules! impl_case_hdr {
        ($ty:ty, $fresh:expr) => {
            impl CaseHdr for $ty {
                fn fresh() -> Self {
                    $fresh
                }
                fn force_map(&mut self) {
                    if let Some(names) = self.header_name_map.as_mut() {
                        names.force_map(&self.base.headers);
                    }
                }
                fn is_list(&self) -> bool {
                    matches!(self.header_name_map, Some(CaseNames::List(_)))
                }
                fn is_map(&self) -> bool {
                    matches!(self.header_name_map, Some(CaseNames::Map(_)))
                }
                fn append(&mut self, name: impl IntoCaseHeaderName, value: &str) -> Result<bool> {
                    self.append_header(name, value.to_string())
                }
                fn insert(&mut self, name: impl IntoCaseHeaderName, value: &str) -> Result<()> {
                    self.insert_header(name, value.to_string())
                }
                fn remove<'a, N: ?Sized>(&mut self, name: &'a N) -> Option<HeaderValue>
                where
                    &'a N: 'a + AsHeaderName,
                {
                    self.remove_header(name)
                }
                fn wire(&self) -> Vec<u8> {
                    let mut buf: Vec<u8> = vec![];
                    self.header_to_h1_wire(&mut buf);
                    buf
                }
                fn mapped_names(&self) -> Vec<(String, String)> {
                    mapped(|f| self.map(f))
                }
                fn case_iter(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
                    self.case_header_iter()
                        .map(|(n, v)| (n.as_slice().to_vec(), v.as_bytes().to_vec()))
                        .collect()
                }
                fn has_case_names(&self) -> bool {
                    self.has_case()
                }
            }
        };
    }
    impl_case_hdr!(
        RequestHeader,
        RequestHeader::build("GET", b"/", None).unwrap()
    );
    impl_case_hdr!(ResponseHeader, ResponseHeader::new(None));

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const SHARED_NAMES: [&str; 8] = [
        "host",
        "x-lit-a",
        "accept",
        "content-type",
        "x-a",
        "x-b",
        "set-cookie",
        "vary",
    ];
    const STATIC_SPELLINGS: [&str; 6] = ["Host", "hOST", "X-Lit-A", "x-lit-a", "X-LIT-A", "Accept"];

    fn base_name(i: usize) -> String {
        match SHARED_NAMES.get(i) {
            Some(name) => name.to_string(),
            None => format!("x-n{i}"),
        }
    }

    fn respell(rng: &mut XorShift, name: &str) -> String {
        name.chars()
            .map(|c| {
                if rng.below(2) == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    }

    /// Drive a list-backed header and a forced-map one through the same operations. The map
    /// is what `http` keeps in order by itself, so it is the oracle for the list.
    fn run_differential<H: CaseHdr>(seed: u64, ops: usize, pool: usize) -> (bool, bool) {
        let mut rng = XorShift(seed);
        let mut subject = H::fresh();
        let mut oracle = H::fresh();
        oracle.force_map();
        let (mut saw_list, mut saw_map) = (false, false);
        let mut history: Vec<String> = vec![];

        for step in 0..ops {
            let base = base_name(rng.below(pool));
            let value = format!("v{step}");
            let kind = rng.below(7);
            let op = rng.below(10);
            let spelling = respell(&mut rng, &base);
            let literal = STATIC_SPELLINGS[rng.below(STATIC_SPELLINGS.len())];
            history.push(format!("{op}:{kind}:{spelling}/{literal}"));

            macro_rules! name_op {
                ($method:ident) => {{
                    match kind {
                        0 => (
                            format!("{:?}", subject.$method(spelling.clone(), &value)),
                            format!("{:?}", oracle.$method(spelling.clone(), &value)),
                        ),
                        1 => (
                            format!("{:?}", subject.$method(literal, &value)),
                            format!("{:?}", oracle.$method(literal, &value)),
                        ),
                        2 => {
                            let name = HeaderName::from_bytes(spelling.as_bytes()).unwrap();
                            (
                                format!("{:?}", subject.$method(name.clone(), &value)),
                                format!("{:?}", oracle.$method(name, &value)),
                            )
                        }
                        3 => {
                            let name = HeaderName::from_bytes(spelling.as_bytes()).unwrap();
                            (
                                format!("{:?}", subject.$method(&name, &value)),
                                format!("{:?}", oracle.$method(&name, &value)),
                            )
                        }
                        4 => {
                            let name = bytes::Bytes::from(spelling.clone().into_bytes());
                            (
                                format!("{:?}", subject.$method(name.clone(), &value)),
                                format!("{:?}", oracle.$method(name, &value)),
                            )
                        }
                        5 => {
                            let name = CaseHeaderName::new(spelling.clone());
                            (
                                format!("{:?}", subject.$method(name.clone(), &value)),
                                format!("{:?}", oracle.$method(name, &value)),
                            )
                        }
                        _ => {
                            let name = spelling.clone();
                            (
                                format!("{:?}", subject.$method(name.clone(), &value)),
                                format!("{:?}", oracle.$method(name, &value)),
                            )
                        }
                    }
                }};
            }

            let (got, want) = match op {
                0..=3 => name_op!(append),
                4..=5 => name_op!(insert),
                6..=8 => match kind % 3 {
                    0 => (
                        format!("{:?}", subject.remove(spelling.as_str())),
                        format!("{:?}", oracle.remove(spelling.as_str())),
                    ),
                    1 => {
                        let name = spelling.clone();
                        (
                            format!("{:?}", subject.remove(&name)),
                            format!("{:?}", oracle.remove(&name)),
                        )
                    }
                    _ => {
                        let name = HeaderName::from_bytes(spelling.as_bytes()).unwrap();
                        (
                            format!("{:?}", subject.remove(&name)),
                            format!("{:?}", oracle.remove(&name)),
                        )
                    }
                },
                _ => {
                    subject = subject.clone();
                    (String::new(), String::new())
                }
            };

            saw_list |= subject.is_list();
            saw_map |= subject.is_map();
            let ctx = || format!("seed {seed:#x} step {step} ops {history:?}");
            assert_eq!(got, want, "result differs: {}", ctx());
            assert_eq!(subject.wire(), oracle.wire(), "wire differs: {}", ctx());
            assert_eq!(
                subject.mapped_names(),
                oracle.mapped_names(),
                "map() differs: {}",
                ctx()
            );
            assert_eq!(
                subject.case_iter(),
                oracle.case_iter(),
                "case_header_iter() differs: {}",
                ctx()
            );
            assert_eq!(subject.has_case_names(), oracle.has_case_names());
        }
        (saw_list, saw_map)
    }

    #[test]
    fn case_names_list_matches_the_map_over_random_sequences() {
        let (mut lists, mut maps) = (0u32, 0u32);
        for i in 0..20_000u64 {
            let seed = 0x9E37_79B9_7F4A_7C15u64 ^ (i + 1).wrapping_mul(0x0100_0000_01B3);
            let mut sizes = XorShift(seed | 1);
            let pool = [3, 6, 12, 40, 100][sizes.below(5)];
            let ops = 1 + sizes.below(if pool == 100 { 260 } else { 80 });
            let (list, map) = run_differential::<RequestHeader>(seed, ops, pool);
            let (list2, map2) = run_differential::<ResponseHeader>(seed, ops, pool);
            assert_eq!((list, map), (list2, map2));
            lists += list as u32;
            maps += map as u32;
        }
        // both storages were really exercised
        assert!(lists > 10_000, "{lists}");
        assert!(maps > 100, "{maps}");
    }

    fn fill<H: CaseHdr>(count: usize) -> H {
        let mut h = H::fresh();
        for i in 0..count {
            h.append(format!("X-Name-{i}"), "v").unwrap();
        }
        h
    }

    fn promotes_before_a_scan<H: CaseHdr>() {
        let h = fill::<H>(CASE_LIST_SCAN_MAX);
        assert!(h.is_list());

        // a second value of an existing name needs a scan of the run
        let mut a = h.clone();
        a.append("x-name-3", "w").unwrap();
        assert!(a.is_map());
        assert!(a.wire().starts_with(b"X-Name-0: v\r\n"));
        assert!(a.wire().windows(12).any(|w| w == b"x-name-3: w\r"));

        // replacing a value needs one too
        let mut b = h.clone();
        b.insert("x-NAME-5", "w").unwrap();
        assert!(b.is_map());
        assert!(b.wire().windows(12).any(|w| w == b"x-NAME-5: w\r"));

        // so does removing a name
        let mut c = h.clone();
        assert!(c.remove("x-name-1").is_some());
        assert!(c.is_map());
        assert!(c
            .wire()
            .starts_with(b"X-Name-0: v\r\nX-Name-63: v\r\nX-Name-2: v\r\n"));
        assert_eq!(c.case_iter().len(), CASE_LIST_SCAN_MAX - 1);

        // a miss still promotes, and keeps every header
        let mut d = h.clone();
        assert!(d.remove("absent").is_none());
        assert!(d.is_map());
        assert_eq!(d.wire(), h.wire());

        // one below the bound stays a list
        let mut e = fill::<H>(CASE_LIST_SCAN_MAX - 1);
        e.append("x-name-3", "w").unwrap();
        assert!(e.is_list());
    }

    #[test]
    fn long_list_promotes_before_a_scan() {
        promotes_before_a_scan::<RequestHeader>();
        promotes_before_a_scan::<ResponseHeader>();
    }

    #[test]
    fn wire_never_writes_another_header_name() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("Host", "a").unwrap();
        req.append_header("X-Two", "b").unwrap();
        let Some(CaseNames::List(list)) = req.header_name_map.as_mut() else {
            panic!("a short header set is kept as a list");
        };
        list.swap(0, 1);

        let wire = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wire_of_request(&req)));
        if cfg!(debug_assertions) {
            assert!(wire.is_err(), "a mismatched name must trip the debug check");
        } else {
            assert_eq!(wire.unwrap(), b"host: a\r\nx-two: b\r\n");
        }
    }

    #[test]
    fn same_name_ignoring_case_matches_the_std_compare() {
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
        for _ in 0..200_000 {
            let len = (rng.next() % 20) as usize;
            let key: Vec<u8> = (0..len)
                .map(|_| (rng.next() % 128) as u8)
                .map(|b| b.to_ascii_lowercase())
                .collect();
            let mut case: Vec<u8> = key
                .iter()
                .map(|&b| {
                    if rng.next() % 2 == 0 {
                        b.to_ascii_uppercase()
                    } else {
                        b
                    }
                })
                .collect();
            match rng.next() % 4 {
                0 if len > 0 => case[(rng.next() as usize) % len] = rng.next() as u8,
                1 if len > 0 => case[(rng.next() as usize) % len] ^= 0x20,
                _ => {}
            }
            assert_eq!(
                same_name_ignoring_case(&case, &key),
                case.eq_ignore_ascii_case(&key),
                "{case:?} vs {key:?}"
            );
        }
        assert!(!same_name_ignoring_case(b"abc", b"abcd"));
    }

    #[test]
    fn too_many_headers_keep_the_error_text() {
        fn fill(mut append: impl FnMut(String) -> Result<bool>) -> String {
            for i in 0..40_000 {
                if let Err(e) = append(format!("x-{i}")) {
                    return e.to_string();
                }
            }
            panic!("no overflow after 40000 distinct names");
        }

        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        let msg = fill(|n| req.append_header(n, "v"));
        assert!(
            msg.contains("header name map size overflows MAX_SIZE"),
            "{msg}"
        );
        // the header is still usable
        assert!(!wire_of_request(&req).is_empty());

        let mut resp = ResponseHeader::new(None);
        let msg = fill(|n| resp.append_header(n, "v"));
        assert!(
            msg.contains("header name map size overflows MAX_SIZE"),
            "{msg}"
        );
        assert!(!wire_of_response(&resp).is_empty());

        // without case tracking the value map reports it
        let mut plain = RequestHeader::new_no_case(None);
        let msg = fill(|n| plain.append_header(n, "v"));
        assert!(
            msg.contains("header value map size overflows MAX_SIZE"),
            "{msg}"
        );
    }

    // These two no longer need patched_http1: the target carries no representable
    // path-and-query, so the Uri is rooted without consulting the linked http crate.
    #[test]
    fn test_invalid_path() {
        let raw_path = b"Hello\xF0\x90\x80World";
        let req = RequestHeader::build("GET", &raw_path[..], None).unwrap();
        assert_eq!("/", req.uri.path_and_query().unwrap());
        assert_eq!(raw_path, req.raw_path());
        assert!(!req.raw_path_is_utf8());
    }

    #[test]
    fn test_override_invalid_path() {
        let raw_path = b"Hello\xF0\x90\x80World";
        let mut req = RequestHeader::build("GET", &raw_path[..], None).unwrap();
        assert_eq!("/", req.uri.path_and_query().unwrap());
        assert_eq!(raw_path, req.raw_path());

        let new_path = "/HelloWorld";
        req.set_uri(Uri::builder().path_and_query(new_path).build().unwrap());
        assert_eq!(new_path, req.uri.path_and_query().unwrap());
        assert_eq!(new_path.as_bytes(), req.raw_path());
        assert!(req.raw_path_is_utf8());
    }

    #[test]
    fn test_invalid_path_with_leading_slash_reaches_the_uri() {
        // The same bytes in origin-form take the early return, which stores the lossy
        // rendering instead of rooting: from_utf8_lossy always yields valid UTF-8, and the
        // high bytes it produces are accepted as a path without relying on the linked http
        // crate. Contrast test_invalid_path, where these bytes have no leading slash and so
        // no representable component at all.
        for (raw_path, expected) in [
            (&b"/Hello\xF0\x90\x80World"[..], "/Hello\u{FFFD}World"),
            (b"/Hello\xF0\x90\x80World?q=1", "/Hello\u{FFFD}World?q=1"),
            (b"/\xF0\x90\x80", "/\u{FFFD}"),
        ] {
            let req = RequestHeader::build("GET", raw_path, None).unwrap();
            let label = String::from_utf8_lossy(raw_path);
            assert_eq!(expected, req.uri.path_and_query().unwrap(), "{label}");
            assert_eq!(raw_path, req.raw_path(), "{label}");
            assert!(!req.raw_path_is_utf8(), "{label}");
        }
    }

    #[test]
    fn test_absolute_form_http() {
        // The Uri exposes the path component, while raw_path() keeps the target
        // verbatim for the wire.
        let req = RequestHeader::build("GET", b"http://host/path?query=1", None).unwrap();
        assert_eq!("/path?query=1", req.uri.path_and_query().unwrap().as_str());
        assert_eq!("/path", req.uri.path());
        assert_eq!(b"http://host/path?query=1", req.raw_path());
    }

    #[test]
    fn test_absolute_form_https() {
        let req = RequestHeader::build("GET", b"https://example.com/a/b/c?d=e", None).unwrap();
        assert_eq!("/a/b/c?d=e", req.uri.path_and_query().unwrap().as_str());
        assert_eq!("/a/b/c", req.uri.path());
    }

    #[test]
    fn test_absolute_form_no_path() {
        // No path component, so the Uri is left at its default of "/".
        let req = RequestHeader::build("GET", b"http://host", None).unwrap();
        assert_eq!("/", req.uri.path());
        assert_eq!(Some("/"), req.uri.path_and_query().map(|pq| pq.as_str()));
        assert_eq!(b"http://host", req.raw_path());
    }

    #[test]
    fn test_absolute_form_root() {
        let req = RequestHeader::build("GET", b"http://host/", None).unwrap();
        assert_eq!("/", req.uri.path());
    }

    #[test]
    fn test_absolute_form_no_path_with_query() {
        // "http://host?query" has no path; origin-form requires at least "/"
        // (§3.2.1), so the query is anchored to the root on the stored Uri.
        let req = RequestHeader::build("GET", b"http://host?query=1", None).unwrap();
        assert_eq!("/", req.uri.path());
        assert_eq!(Some("query=1"), req.uri.query());
        assert_eq!("/?query=1", req.uri.path_and_query().unwrap().as_str());
        assert_eq!(b"http://host?query=1", req.raw_path());
    }

    #[test]
    fn test_absolute_form_uri_has_no_authority() {
        // Scheme and authority are deliberately kept off the Uri: the proxy layer
        // reconciles the target authority against `Host` from the raw bytes, and a
        // populated uri.authority() would divert it to rewriting the target instead.
        let req = RequestHeader::build("GET", b"http://host:8080/path?q=1", None).unwrap();
        assert_eq!(None, req.uri.scheme_str());
        assert_eq!(None, req.uri.authority());
        assert_eq!("/path", req.uri.path());
        assert_eq!(b"http://host:8080/path?q=1", req.raw_path());
    }

    #[test]
    fn test_fragment_is_not_forwarded() {
        // A fragment is not part of the request-target (§3.2) and is separated from the
        // URI before dereference (RFC 3986 §3.5), so it must not reach the upstream
        // request-line.
        for (target, raw, path) in [
            (&b"http://host/p#frag"[..], &b"http://host/p"[..], "/p"),
            (b"http://host#frag", b"http://host", "/"),
            (b"http://host?q=1#frag", b"http://host?q=1", "/"),
            // Both authority classifiers terminate at `#`, so a fragment cannot smuggle
            // userinfo or a second authority past `Host` reconciliation.
            (b"http://host#@evil.example/", b"http://host", "/"),
        ] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            let target = String::from_utf8_lossy(target);
            assert_eq!(raw, req.raw_path(), "{target}");
            assert_eq!(path, req.uri.path(), "{target}");
        }

        // Origin-form fragments are already dropped by the Uri, so stripping here keeps
        // absolute-form consistent with origin-form rather than diverging from it.
        let req = RequestHeader::build("GET", b"/p#frag", None).unwrap();
        assert_eq!(b"/p", req.raw_path());

        // CONNECT reconciles `Host` against the `#`-truncated prefix, so the stored
        // bytes are exactly the ones that were validated.
        let req = RequestHeader::build("CONNECT", b"host:443#x", None).unwrap();
        assert_eq!(b"host:443", req.raw_path());

        // `#` is ASCII, so the strip applies to targets that are not valid UTF-8 too.
        // Those are forwarded verbatim, so a fragment left on them would reach the wire.
        let req = RequestHeader::build("GET", b"http://host/p\xff#frag", None).unwrap();
        assert_eq!(b"http://host/p\xff", req.raw_path());
        assert!(!req.raw_path_is_utf8());

        // Origin-form takes the early return, so it reaches the strip by a different path
        // than the absolute-form case above. Stripping before the UTF-8 check is what keeps
        // the two consistent: the Uri drops a fragment on its own, but these bytes go to
        // the wire verbatim, and `validate_connect_authority` truncates at `#` regardless.
        let req = RequestHeader::build("GET", b"/a\xff#frag", None).unwrap();
        assert_eq!(b"/a\xff", req.raw_path());
        assert!(!req.raw_path_is_utf8());
    }

    #[test]
    fn test_target_that_is_only_a_fragment_falls_back_to_root() {
        // Stripping the fragment can leave nothing behind. There is nothing useful to keep
        // verbatim for an empty target, so it resolves through the Uri, which renders it as
        // "/" -- the same target these produced before, now stated by the variant rather
        // than inferred from a zero-length byte vector.
        for target in [&b""[..], b"#", b"#frag", b"#/admin"] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            let label = String::from_utf8_lossy(target);
            assert_eq!(b"/", req.raw_path(), "{label}");
            assert_eq!(RawTarget::FromUri, req.raw_target, "{label}");
        }

        // Asterisk-form and query-only targets survive their fragment rather than
        // collapsing to the root, because the Uri round-trips both.
        let req = RequestHeader::build("OPTIONS", b"*#frag", None).unwrap();
        assert_eq!(b"*", req.raw_path());
        assert_eq!(Some("*"), req.uri.path_and_query().map(|pq| pq.as_str()));

        let req = RequestHeader::build("GET", b"?q=1#frag", None).unwrap();
        assert_eq!(b"?q=1", req.raw_path());
        assert_eq!(Some("q=1"), req.uri.query());
    }

    #[test]
    fn test_non_utf8_target_still_yields_a_path() {
        // The classifier reads raw bytes, so a non-UTF-8 target must not fall back to
        // putting the whole URL into the Uri: uri.path() is what applications route on,
        // and it has to agree with the authority that was validated.
        let req = RequestHeader::build("GET", b"http://host/p\xff", None).unwrap();
        assert_eq!(b"http://host/p\xff", req.raw_path());
        assert!(!req.raw_path_is_utf8());
        assert_eq!(None, req.uri.authority());
        assert_eq!("/p\u{FFFD}", req.uri.path());

        // The authority-form CONNECT target is preserved in raw_path even when non-UTF-8.
        // Its Uri is rooted like any other target with no absolute-form authority.
        let req = RequestHeader::build("CONNECT", b"ho\xffst:443", None).unwrap();
        assert_eq!(b"ho\xffst:443", req.raw_path());
        assert_eq!("/", req.uri.path());
        assert!(!req.raw_path_is_utf8());

        // Origin-form keeps its lossy rendering and its original bytes.
        let req = RequestHeader::build("GET", b"/p-\xff", None).unwrap();
        assert_eq!(b"/p-\xff", req.raw_path());
        assert_eq!("/p-\u{FFFD}", req.uri.path());
    }

    #[test]
    fn test_query_only_target_keeps_its_query() {
        // "?q=1" carries no authority and no path, but it does carry a query. Dropping it
        // would leave filters and cache keys reading a query-less Uri while the upstream
        // receives the query.
        let req = RequestHeader::build("GET", b"?q=1", None).unwrap();
        assert_eq!(b"?q=1", req.raw_path());
        assert_eq!(Some("q=1"), req.uri.query());
        assert_eq!("/", req.uri.path());
        assert_eq!(RawTarget::FromUri, req.raw_target);
    }

    #[test]
    fn test_set_uri_clears_non_origin_form_target() {
        // A filter rewriting the target through set_uri must not leave absolute-form or
        // CONNECT bytes behind to be serialized.
        let mut req = RequestHeader::build("GET", b"http://host/abs?q=1", None).unwrap();
        req.set_uri("/replaced".parse().unwrap());
        assert_eq!(b"/replaced", req.raw_path());
        assert_eq!(RawTarget::FromUri, req.raw_target);

        let mut req = RequestHeader::build("CONNECT", b"example.com:443", None).unwrap();
        req.set_uri("/replaced".parse().unwrap());
        assert_eq!(b"/replaced", req.raw_path());
        assert!(req.raw_path_is_utf8());
    }

    #[test]
    fn test_unclassifiable_targets_are_anchored_to_the_root() {
        // Targets without absolute-form authority remain in raw_path() for the wire and
        // have a rooted Uri, independent of the linked http crate. A second parser
        // splitting at the first "://" could extract "/admin", although the reconciled
        // classifier stops at the first scheme-terminating colon and never validates that
        // path; rooting proves no such path was extracted.
        for target in [
            &b"foo:bar://evil.example/admin"[..],
            b"myproto:x://evil.example/admin",
            b"myproto:opaque",
        ] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            let label = String::from_utf8_lossy(target);
            assert_eq!(
                RawTargetAuthority::None,
                raw_target_authority(req.raw_path()),
                "{label}"
            );
            // No absolute-form authority means no path component to isolate, so "/admin"
            // cannot appear here.
            assert_eq!("/", req.uri.path(), "{label}");
            // Wire serialization uses raw_path(), which is verbatim.
            assert_eq!(target, req.raw_path(), "{label}");
        }

        // An ambiguous authority is anchored for the same reason: normalization could move
        // the authority boundary, so no path split out of it would be trustworthy.
        let req = RequestHeader::build("GET", b"http:///path", None).unwrap();
        assert_eq!("/", req.uri.path());
        assert_eq!(b"http:///path", req.raw_path());
    }

    #[test]
    fn test_relative_target_without_a_scheme_is_anchored_to_the_root() {
        // These targets have neither an authority nor a valid path-and-query, so their
        // bytes remain in raw_path() for the H1 wire while the Uri is rooted. H2 egress
        // derives :path from the Uri; "/" is required because "foo/bar" is not an absolute
        // path and therefore is invalid for :path (RFC 9113 section 8.3.1). See
        // test_h2_path_is_rooted_for_targets_with_no_authority for this trade.
        for target in [&b"foo/bar"[..], b"host/admin", b"foo", b"foo?q=1"] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            let label = String::from_utf8_lossy(target);
            assert_eq!(
                RawTargetAuthority::None,
                raw_target_authority(req.raw_path()),
                "{label}"
            );
            assert_eq!("/", req.uri.path_and_query().unwrap(), "{label}");
            assert_eq!(target, req.raw_path(), "{label}");
        }
    }

    #[test]
    fn test_origin_form_raw_path_is_byte_identical() {
        // Origin-form is the hot path and must round-trip through the Uri untouched.
        for target in [
            &b"/"[..],
            b"/index.html",
            b"/a/b/c?d=e&f=g",
            b"/%2e%2e/x",
            b"/a+b/c%20d",
            b"*",
        ] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            assert_eq!(
                target,
                req.raw_path(),
                "{}",
                String::from_utf8_lossy(target)
            );
            assert!(req.raw_path_is_utf8());
        }
    }

    #[test]
    fn test_non_origin_form_survives_clone_and_parts_round_trip() {
        let req = RequestHeader::build("GET", b"http://host:8080/p?q=1", None).unwrap();

        let cloned = req.clone();
        assert_eq!(req.raw_path(), cloned.raw_path());
        assert_eq!(req.uri.path(), cloned.uri.path());
        assert_eq!(req.raw_path_is_utf8(), cloned.raw_path_is_utf8());

        // ReqParts carries no raw target, so the round-trip falls back to the Uri and
        // yields the origin-form path rather than the original absolute-form target.
        let from_parts = RequestHeader::from(req.as_owned_parts());
        assert_eq!(b"/p?q=1", from_parts.raw_path());
        assert!(from_parts.raw_path_is_utf8());
    }

    #[test]
    fn test_connect_authority_form() {
        // Authority-form (§3.2.3) is CONNECT's only target form and must reach the tunnel
        // destination verbatim through raw_path(). Storing "example.com:443" as
        // path-and-query makes construction depend on whether the linked http version
        // requires origin-form's leading slash; rejection would break every CONNECT, not
        // one field. Rooting the Uri makes construction version-independent.
        let req = RequestHeader::build("CONNECT", b"example.com:443", None).unwrap();
        assert_eq!(b"example.com:443", req.raw_path());
        assert_eq!(None, req.uri.authority());
        assert_eq!("/", req.uri.path());
    }

    #[test]
    fn test_connect_authority_form_shapes_pass_through() {
        // Parsing deliberately does not validate the authority grammar: that belongs to
        // the authority module, which applications running custom protocols can opt out
        // of. What this level guarantees is that whichever shape arrives reaches the
        // tunnel destination byte-identically, covering both the IP-literal and reg-name
        // forms of RFC 3986 §3.2.2. The entire target is preserved in raw_path() for the wire.
        for target in [
            &b"[v7.x]:443"[..],
            b"[vF.a:b~!$&'()*+,;=]:8443",
            b"[::1]:443",
            b"[2001:db8::1]:8443",
            b"127.0.0.1:443",
            b"sub.example.com:8080",
            b"host-with-dash:1",
            b"a_b:443",
        ] {
            let req = RequestHeader::build("CONNECT", target, None).unwrap();
            let label = String::from_utf8_lossy(target);
            assert_eq!(target, req.raw_path(), "{label}");
            // These invalid path-and-query forms must construct regardless of which http
            // version is linked.
            assert_eq!("/", req.uri.path(), "{label}");
        }
    }

    #[test]
    fn test_set_raw_path_replaces_all_target_state() {
        // set_raw_path computes every field before storing any of them, so a mutation
        // leaves nothing from the previous target behind.
        //
        // The rejection half of that contract is not covered here: the pinned http
        // fork accepts every request-target, including spaces and control bytes, so
        // the error path is unreachable in this configuration. Forbidden bytes are
        // caught when the request-line is serialized instead.
        let mut req = RequestHeader::build("GET", b"/path-\xff", None).unwrap();
        assert!(!req.raw_path_is_utf8());
        assert!(matches!(req.raw_target, RawTarget::Lossy(_)));

        req.set_raw_path(b"/plain").unwrap();
        assert_eq!(b"/plain", req.raw_path());
        assert_eq!("/plain", req.uri.path());
        assert!(req.raw_path_is_utf8());
        assert_eq!(RawTarget::FromUri, req.raw_target);

        req.set_raw_path(b"http://host/abs?q=1").unwrap();
        assert_eq!(b"http://host/abs?q=1", req.raw_path());
        assert_eq!("/abs", req.uri.path());
        assert!(req.raw_path_is_utf8());
    }

    #[test]
    fn test_raw_target_variant_per_request_target_form() {
        // The variant alone decides both the wire bytes and whether they are UTF-8.
        // Storing "is there a stored copy" and "is it UTF-8" as separate fields allowed a
        // fourth, meaningless combination, and an empty stored copy that read as an empty
        // request-target rather than as "defer to the Uri".
        let req = RequestHeader::build("GET", b"http://host/path", None).unwrap();
        assert_eq!(
            RawTarget::Verbatim(b"http://host/path".to_vec().into()),
            req.raw_target
        );
        assert!(req.raw_path_is_utf8());

        let req = RequestHeader::build("CONNECT", b"example.com:443", None).unwrap();
        assert_eq!(
            RawTarget::Verbatim(b"example.com:443".to_vec().into()),
            req.raw_target
        );
        assert!(req.raw_path_is_utf8());

        let req = RequestHeader::build("GET", b"/path-\xff", None).unwrap();
        assert_eq!(
            RawTarget::Lossy(b"/path-\xff".to_vec().into()),
            req.raw_target
        );
        assert!(!req.raw_path_is_utf8());

        for target in [&b"/path"[..], b"*"] {
            let req = RequestHeader::build("GET", target, None).unwrap();
            let label = String::from_utf8_lossy(target);
            assert_eq!(RawTarget::FromUri, req.raw_target, "{label}");
            assert!(req.raw_path_is_utf8(), "{label}");
        }
    }

    #[test]
    fn test_set_raw_path_clears_stale_connect_fallback() {
        // Reusing a header: the CONNECT authority-form target must not survive into
        // a subsequent origin-form request via a stale RawTarget::Verbatim.
        let mut req = RequestHeader::build("CONNECT", b"example.com:443", None).unwrap();
        assert_eq!(b"example.com:443", req.raw_path());
        req.set_method(Method::GET);
        req.set_raw_path(b"/ok").unwrap();
        assert_eq!(b"/ok", req.raw_path());
        assert_eq!("/ok", req.uri.path());
    }

    #[test]
    fn test_absolute_form_set_raw_path_mutation() {
        // The mutation path, not just construction via build().
        let mut req = RequestHeader::build("GET", b"/original", None).unwrap();
        assert_eq!("/original", req.uri.path());
        req.set_raw_path(b"http://host/mutated?q=1").unwrap();
        assert_eq!("/mutated?q=1", req.uri.path_and_query().unwrap().as_str());
        assert_eq!("/mutated", req.uri.path());
    }

    #[test]
    fn test_absolute_form_with_port() {
        let req = RequestHeader::build("GET", b"http://host:8080/path", None).unwrap();
        assert_eq!("/path", req.uri.path());
    }

    #[test]
    fn test_absolute_form_uppercase_scheme() {
        // RFC 3986 §3.1: scheme is case-insensitive.
        let req = RequestHeader::build("GET", b"HTTP://HOST/path", None).unwrap();
        assert_eq!("/path", req.uri.path());
    }

    #[test]
    fn test_absolute_form_non_http_scheme() {
        // scheme().is_some() admits any valid scheme, not just http/https.
        let req = RequestHeader::build("GET", b"ftp://host/path", None).unwrap();
        assert_eq!("/path", req.uri.path());
    }

    #[test]
    fn test_origin_form_unchanged() {
        let req = RequestHeader::build("GET", b"/path?q=1", None).unwrap();
        assert_eq!("/path?q=1", req.uri.path_and_query().unwrap().as_str());
    }

    #[test]
    fn test_origin_form_with_scheme_in_query() {
        // An origin-form path whose query contains "://" must not be mistaken
        // for absolute-form (guarded by the starts_with('/') fast path).
        let req = RequestHeader::build("GET", b"/redir?url=http://other", None).unwrap();
        assert_eq!(
            "/redir?url=http://other",
            req.uri.path_and_query().unwrap().as_str()
        );
    }

    #[test]
    fn test_asterisk_form_unchanged() {
        let req = RequestHeader::build("OPTIONS", b"*", None).unwrap();
        assert_eq!("*", req.uri.path_and_query().unwrap().as_str());
    }

    #[test]
    fn test_authority_form_raw_path() {
        let mut req = RequestHeader::new_no_case(None);
        req.set_method(Method::CONNECT);
        req.set_uri(Uri::builder().authority("pingora.org:443").build().unwrap());

        assert!(req.uri.path_and_query().is_none());
        assert_eq!(b"pingora.org:443", req.raw_path());
        assert!(req.raw_path_is_utf8());
    }

    #[test]
    fn test_reason_phrase() {
        let mut resp = ResponseHeader::new(None);
        let reason = resp.get_reason_phrase().unwrap();
        assert_eq!(reason, "OK");

        resp.set_reason_phrase(Some("FooBar")).unwrap();
        let reason = resp.get_reason_phrase().unwrap();
        assert_eq!(reason, "FooBar");

        resp.set_reason_phrase(Some("OK")).unwrap();
        let reason = resp.get_reason_phrase().unwrap();
        assert_eq!(reason, "OK");

        resp.set_reason_phrase(None).unwrap();
        let reason = resp.get_reason_phrase().unwrap();
        assert_eq!(reason, "OK");
    }

    #[test]
    fn set_test_send_end_stream() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_send_end_stream(true);

        // None for requests that are not h2
        assert!(req.send_end_stream().is_none());

        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_version(Version::HTTP_2);

        // Some(true) by default for h2
        assert!(req.send_end_stream().unwrap());

        req.set_send_end_stream(false);
        // Some(false)
        assert!(!req.send_end_stream().unwrap());
    }

    #[test]
    fn set_test_set_content_length() {
        let mut resp = ResponseHeader::new(None);
        resp.set_content_length(10).unwrap();

        assert_eq!(
            b"10",
            resp.headers
                .get(http::header::CONTENT_LENGTH)
                .map(|d| d.as_bytes())
                .unwrap()
        );
    }

    #[test]
    fn normalize_field_value_no_fold_is_zero_copy() {
        // The value has no newline at all -> the input `Bytes` must be
        // returned untouched (same allocation). We assert pointer/length
        // identity via `Bytes::ptr_eq` semantics: cloning a `Bytes` shares
        // the same underlying buffer, so comparing byte content + length
        // is sufficient to confirm no allocation happened.
        let input = bytes::Bytes::from_static(b"text/html; charset=utf-8");
        let out = normalize_field_value(input.clone());
        assert_eq!(out, input);
        assert_eq!(out.as_ptr(), input.as_ptr());
    }

    #[test]
    fn normalize_field_value_single_fold() {
        // CRLF + SP continuation collapses to a single SP.
        let input = bytes::Bytes::from_static(b"obs\r\n fold");
        assert_eq!(&normalize_field_value(input)[..], b"obs fold");
    }

    #[test]
    fn normalize_field_value_multiple_folds_mixed_ws() {
        // "obs\r\n fold\r\n\t line" -> "obs fold line". Each fold becomes
        // exactly one SP regardless of how many SP/HTAB chars the
        // continuation indented with.
        let input = bytes::Bytes::from_static(b"obs\r\n fold\r\n\t line");
        assert_eq!(&normalize_field_value(input)[..], b"obs fold line");
    }

    #[test]
    fn normalize_field_value_collapses_long_indent() {
        // Real-world CSP-style values often indent continuations with many
        // spaces. All of that indent collapses to a single SP.
        let input =
            bytes::Bytes::from_static(b"default-src 'self';\r\n        script-src 'self' blob:");
        assert_eq!(
            &normalize_field_value(input)[..],
            b"default-src 'self'; script-src 'self' blob:"
        );
    }

    #[test]
    fn normalize_field_value_removes_all_cr_and_lf() {
        // After normalization no CR or LF byte may survive in the value
        // (each obs-fold collapses to a single SP).
        let input = bytes::Bytes::from_static(b"a\r\n b\r\n c\r\n d");
        let out = normalize_field_value(input);
        assert!(!out.contains(&b'\r'));
        assert!(!out.contains(&b'\n'));
        assert_eq!(&out[..], b"a b c d");
    }

    #[test]
    fn normalize_field_value_bare_lf() {
        // Defensive: bare LF (no preceding CR) is also treated as a fold,
        // since the implementation splits on `\n` alone.
        let input = bytes::Bytes::from_static(b"obs\n fold");
        assert_eq!(&normalize_field_value(input)[..], b"obs fold");
    }

    #[test]
    fn normalize_field_value_empty() {
        let input = bytes::Bytes::new();
        let out = normalize_field_value(input.clone());
        assert_eq!(out, input);
    }

    #[test]
    fn header_value_from_raw_round_trip() {
        // End-to-end: a folded value parses into a HeaderValue whose bytes
        // contain no CR/LF and equal the normalized form.
        let hv = header_value_from_raw(bytes::Bytes::from_static(
            b"default-src 'self';\r\n script-src 'self'",
        ));
        assert_eq!(hv.as_bytes(), b"default-src 'self'; script-src 'self'");
    }

    #[test]
    fn header_value_from_raw_passthrough() {
        // No fold -> bytes preserved exactly.
        let hv = header_value_from_raw(bytes::Bytes::from_static(b"application/json"));
        assert_eq!(hv.as_bytes(), b"application/json");
    }

    // The remaining tests pin down the contract on edge-case inputs.
    // `header_value_from_raw` is `pub`, so any caller (not just our own
    // httparse-driven paths) can pass arbitrary bytes; these cases
    // document what they will get back.

    #[test]
    fn normalize_field_value_leading_newline_no_spurious_space() {
        // A value starting with a fold collapses to just the continuation,
        // with no spurious leading SP.
        let input = bytes::Bytes::from_static(b"\r\n fold");
        assert_eq!(&normalize_field_value(input)[..], b"fold");
    }

    #[test]
    fn normalize_field_value_trailing_newline_no_spurious_space() {
        // A trailing CRLF (or CRLF + WSP that ends the value) is dropped
        // without leaving a trailing SP.
        let input = bytes::Bytes::from_static(b"foo\r\n");
        assert_eq!(&normalize_field_value(input)[..], b"foo");

        let input = bytes::Bytes::from_static(b"a\r\n b\r\n");
        assert_eq!(&normalize_field_value(input)[..], b"a b");
    }

    #[test]
    fn normalize_field_value_only_newlines() {
        // Pathological input made entirely of newlines collapses to empty.
        assert_eq!(
            &normalize_field_value(bytes::Bytes::from_static(b"\r\n"))[..],
            b""
        );
        assert_eq!(
            &normalize_field_value(bytes::Bytes::from_static(b"\n"))[..],
            b""
        );
        assert_eq!(
            &normalize_field_value(bytes::Bytes::from_static(b"\r\n\r\n"))[..],
            b""
        );
    }

    #[test]
    fn normalize_field_value_replaces_bare_cr_with_sp() {
        // Per RFC 9110 section 5.5, stray CR / LF / NUL within a field
        // value MUST be replaced with SP (not stripped, not left in place).
        let cases: &[(&[u8], &[u8])] = &[
            (b"foo\rbar", b"foo bar"),
            (b"foo\r", b"foo "),
            (b"\rfoo", b" foo"),
            (b"\r", b" "),
            (b"\r\r\r", b"   "),
        ];
        for (input, expected) in cases {
            let out = normalize_field_value(bytes::Bytes::copy_from_slice(input));
            assert_eq!(&out[..], *expected, "input = {input:?}");
            assert!(!out.contains(&b'\r'));
            assert!(!out.contains(&b'\n'));
            assert!(!out.contains(&b'\0'));
        }
    }

    #[test]
    fn normalize_field_value_replaces_cr_mid_segment_with_sp() {
        // Mid-segment CR (sits inside a segment, not at a boundary the
        // trim helpers reach) is replaced with SP per RFC 9110 section 5.5.
        let input = bytes::Bytes::from_static(b"foo\rbar\r\n baz");
        assert_eq!(&normalize_field_value(input)[..], b"foo bar baz");
    }

    #[test]
    fn normalize_field_value_replaces_nul_with_sp() {
        // NUL within a field value MUST be replaced with SP per RFC 9110
        // section 5.5. Covers NUL standalone, between CR and LF, and after
        // CRLF.
        let cases: &[(&[u8], &[u8])] = &[
            (b"foo\0bar", b"foo bar"),
            (b"\0\0\0", b"   "),
            (b"foo\0", b"foo "),
            // NUL between CR and LF: each is a stray byte -> three SPs.
            (b"foo\r\0\nbar", b"foo   bar"),
            // NUL after CRLF: CRLF treated as a fold boundary (one SP),
            // NUL replaced with one SP -> two SPs total.
            (b"foo\r\n\0bar", b"foo  bar"),
        ];
        for (input, expected) in cases {
            let out = normalize_field_value(bytes::Bytes::copy_from_slice(input));
            assert_eq!(&out[..], *expected, "input = {input:?}");
            assert!(!out.contains(&b'\r'));
            assert!(!out.contains(&b'\n'));
            assert!(!out.contains(&b'\0'));
        }
    }

    #[test]
    fn header_value_from_raw_handles_invalid_bytes() {
        // Bare CR and NUL aren't valid `field-content`, but
        // `normalize_field_value` replaces them with SP before the
        // unchecked constructor sees them, so no invalid byte ever reaches
        // `HeaderValue`.
        let hv = header_value_from_raw(bytes::Bytes::from_static(b"foo\rbar\0baz"));
        assert_eq!(hv.as_bytes(), b"foo bar baz");
    }
}
