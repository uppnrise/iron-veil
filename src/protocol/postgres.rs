use anyhow::Result;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

#[derive(Debug, Clone)]
pub enum PgMessage {
    Startup(StartupMessage),
    Regular(RegularMessage),
    RowDescription(RowDescription),
    DataRow(DataRow),
    Query(QueryMessage),
    Parse(ParseMessage),
    SSLRequest,
    /// Sent on a separate connection to cancel a running query (code 80877102).
    CancelRequest {
        process_id: u32,
        secret_key: u32,
    },
    /// GSSAPI encryption request (code 80877104); we answer `N`.
    GssEncRequest,
}

#[derive(Debug, Clone)]
pub struct StartupMessage {
    pub protocol_version: u32,
    pub parameters: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct QueryMessage {
    pub query: Bytes,
}

#[derive(Debug, Clone)]
pub struct ParseMessage {
    pub statement: Bytes,
    pub query: Bytes,
    pub param_types: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct RegularMessage {
    pub message_type: u8,
    pub payload: BytesMut,
}

#[derive(Debug, Clone)]
pub struct RowDescription {
    pub fields: Vec<FieldDescription>,
}

#[derive(Debug, Clone)]
pub struct FieldDescription {
    pub name: Bytes,
    pub table_oid: u32,
    pub column_index: u16,
    pub type_oid: u32,
    pub type_len: i16,
    pub type_modifier: i32,
    pub format_code: i16,
}

#[derive(Debug, Clone)]
pub struct DataRow {
    pub values: Vec<Option<BytesMut>>,
}

pub struct PostgresCodec {
    // State to track if we are expecting a startup message (first message)
    // or regular messages.
    is_startup: bool,
    // True when decoding messages sent by the server (upstream); false for client messages.
    // Several message types share a tag byte across directions (e.g. 'D').
    from_server: bool,
}

/// PostgreSQL itself limits startup packets to 10,000 bytes.
const MAX_STARTUP_LEN: usize = 10_000;
/// Protocol-level maximum message size (1 GiB).
const MAX_MESSAGE_LEN: usize = 1 << 30;
/// Never reserve more than this up front for a frame whose body has not arrived yet.
const MAX_PREALLOC: usize = 64 * 1024;

impl PostgresCodec {
    pub fn new() -> Self {
        Self {
            is_startup: true,
            from_server: false,
        }
    }

    pub fn new_upstream() -> Self {
        Self {
            is_startup: false,
            from_server: true,
        }
    }
}

impl Decoder for PostgresCodec {
    type Item = PgMessage;
    type Error = anyhow::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        if src.len() < 4 {
            return Ok(None);
        }

        // Peek at the length
        let mut length_bytes = [0u8; 4];
        length_bytes.copy_from_slice(&src[0..4]);
        let length = u32::from_be_bytes(length_bytes) as usize;

        if self.is_startup {
            // Startup packet: [Length (4 bytes)] [Protocol Version (4 bytes)] [Params...]
            // OR SSLRequest: [Length (4 bytes)] [1234 in high 16 bits] [5679 in low 16 bits]

            if !(8..=MAX_STARTUP_LEN).contains(&length) {
                return Err(anyhow::anyhow!(
                    "Invalid startup packet length {} (expected 8..={})",
                    length,
                    MAX_STARTUP_LEN
                ));
            }

            if src.len() < length {
                src.reserve(length - src.len());
                return Ok(None);
            }

            let mut data = src.split_to(length);
            data.advance(4); // Skip length

            let protocol_version = data.get_u32();

            if protocol_version == 80877103 {
                if length != 8 {
                    return Err(anyhow::anyhow!("Invalid SSLRequest length {}", length));
                }
                // SSL Request (1234.5679)
                // Do NOT set is_startup = false, because the next message will be the actual StartupMessage
                // (or another SSLRequest if we denied it and they try again, though unlikely)
                return Ok(Some(PgMessage::SSLRequest));
            }

            if protocol_version == 80877104 {
                // GSSENCRequest: stay in startup mode, the client falls back after our `N`.
                if length != 8 {
                    return Err(anyhow::anyhow!("Invalid GSSENCRequest length {}", length));
                }
                return Ok(Some(PgMessage::GssEncRequest));
            }

            if protocol_version == 80877102 {
                if length != 16 {
                    return Err(anyhow::anyhow!("Invalid CancelRequest length {}", length));
                }
                let process_id = data.get_u32();
                let secret_key = data.get_u32();
                return Ok(Some(PgMessage::CancelRequest {
                    process_id,
                    secret_key,
                }));
            }

            // Parse Startup Message
            let mut parameters = Vec::new();
            while data.has_remaining() {
                // Read null-terminated strings
                let key = read_cstring(&mut data)?;
                if key.is_empty() {
                    break;
                }
                let value = read_cstring(&mut data)?;
                parameters.push((key, value));
            }

            self.is_startup = false; // Next messages will be regular
            Ok(Some(PgMessage::Startup(StartupMessage {
                protocol_version,
                parameters,
            })))
        } else {
            // Regular packet: [Type (1 byte)] [Length (4 bytes)] [Payload...]
            // Note: The length includes the 4 bytes of the length field itself, but NOT the type byte.

            if src.is_empty() {
                return Ok(None);
            }

            let message_type = src[0];

            if src.len() < 5 {
                return Ok(None);
            }

            let mut length_bytes = [0u8; 4];
            length_bytes.copy_from_slice(&src[1..5]);
            let length = u32::from_be_bytes(length_bytes) as usize;

            // The length field counts itself, so anything below 4 is malformed.
            if !(4..=MAX_MESSAGE_LEN).contains(&length) {
                return Err(anyhow::anyhow!(
                    "Invalid message length {} for type {:?}",
                    length,
                    message_type as char
                ));
            }

            // Total frame size = 1 (type) + length
            let frame_len = 1 + length;

            if src.len() < frame_len {
                // Do not trust the peer: reserve in bounded steps as the body arrives.
                src.reserve((frame_len - src.len()).min(MAX_PREALLOC));
                return Ok(None);
            }

            let mut data = src.split_to(frame_len);
            data.advance(5); // Skip Type (1) + Length (4)

            match message_type {
                b'T' if self.from_server => {
                    // RowDescription
                    need(&data, 2, "RowDescription field count")?;
                    let num_fields = data.get_u16();
                    // Each field needs at least 19 bytes: do not size memory from an untrusted count.
                    let mut fields =
                        Vec::with_capacity((num_fields as usize).min(data.remaining() / 19));
                    for _ in 0..num_fields {
                        let name = read_cstring_bytes(&mut data)?;
                        need(&data, 18, "RowDescription field")?;
                        let table_oid = data.get_u32();
                        let column_index = data.get_u16();
                        let type_oid = data.get_u32();
                        let type_len = data.get_i16();
                        let type_modifier = data.get_i32();
                        let format_code = data.get_i16();

                        fields.push(FieldDescription {
                            name,
                            table_oid,
                            column_index,
                            type_oid,
                            type_len,
                            type_modifier,
                            format_code,
                        });
                    }
                    Ok(Some(PgMessage::RowDescription(RowDescription { fields })))
                }
                b'D' if self.from_server => {
                    // DataRow
                    if data.remaining() < 2 {
                        return Err(anyhow::anyhow!("Malformed DataRow: missing column count"));
                    }
                    let num_cols = data.get_u16();
                    let mut values =
                        Vec::with_capacity((num_cols as usize).min(data.remaining() / 4));
                    for col_idx in 0..num_cols {
                        if data.remaining() < 4 {
                            return Err(anyhow::anyhow!(
                                "Malformed DataRow: missing length for column {}",
                                col_idx
                            ));
                        }
                        let len = data.get_i32();
                        if len == -1 {
                            values.push(None);
                        } else {
                            if len < 0 {
                                return Err(anyhow::anyhow!(
                                    "Malformed DataRow: invalid negative length {} for column {}",
                                    len,
                                    col_idx
                                ));
                            }

                            let len = len as usize;
                            if data.remaining() < len {
                                return Err(anyhow::anyhow!(
                                    "Malformed DataRow: column {} length {} exceeds remaining payload {}",
                                    col_idx,
                                    len,
                                    data.remaining()
                                ));
                            }

                            let val = data.split_to(len);
                            values.push(Some(val));
                        }
                    }
                    Ok(Some(PgMessage::DataRow(DataRow { values })))
                }
                b'Q' if !self.from_server => {
                    let query = read_cstring_bytes(&mut data)?;
                    Ok(Some(PgMessage::Query(QueryMessage { query })))
                }
                b'P' if !self.from_server => {
                    let statement = read_cstring_bytes(&mut data)?;
                    let query = read_cstring_bytes(&mut data)?;
                    need(&data, 2, "Parse parameter count")?;
                    let num_params = data.get_u16();
                    need(&data, num_params as usize * 4, "Parse parameter types")?;
                    let mut param_types = Vec::with_capacity(num_params as usize);
                    for _ in 0..num_params {
                        param_types.push(data.get_u32());
                    }
                    Ok(Some(PgMessage::Parse(ParseMessage {
                        statement,
                        query,
                        param_types,
                    })))
                }
                _ => Ok(Some(PgMessage::Regular(RegularMessage {
                    message_type,
                    payload: data,
                }))),
            }
        }
    }
}

impl Encoder<PgMessage> for PostgresCodec {
    type Error = anyhow::Error;

    fn encode(&mut self, item: PgMessage, dst: &mut BytesMut) -> Result<()> {
        match item {
            PgMessage::Startup(msg) => {
                // Calculate length
                let mut params_len = 0;
                for (k, v) in &msg.parameters {
                    params_len += k.len() + 1 + v.len() + 1;
                }
                params_len += 1; // Final null byte

                let total_len = 4 + 4 + params_len; // Length + ProtoVer + Params

                dst.put_u32(total_len as u32);
                dst.put_u32(msg.protocol_version);
                for (k, v) in &msg.parameters {
                    dst.put_slice(k.as_bytes());
                    dst.put_u8(0);
                    dst.put_slice(v.as_bytes());
                    dst.put_u8(0);
                }
                dst.put_u8(0);
            }
            PgMessage::SSLRequest => {
                dst.put_u32(8);
                dst.put_u32(80877103);
            }
            PgMessage::GssEncRequest => {
                dst.put_u32(8);
                dst.put_u32(80877104);
            }
            PgMessage::CancelRequest {
                process_id,
                secret_key,
            } => {
                dst.put_u32(16);
                dst.put_u32(80877102);
                dst.put_u32(process_id);
                dst.put_u32(secret_key);
            }
            PgMessage::RowDescription(msg) => {
                dst.put_u8(b'T');

                // Calculate length
                let mut len = 4 + 2; // Length + NumFields
                for field in &msg.fields {
                    len += field.name.len() + 1; // Name + Null
                    len += 4 + 2 + 4 + 2 + 4 + 2; // TableOID + ColIdx + TypeOID + TypeLen + TypeMod + Format
                }

                dst.put_u32(len as u32);
                dst.put_u16(msg.fields.len() as u16);

                for field in &msg.fields {
                    dst.put_slice(&field.name);
                    dst.put_u8(0);
                    dst.put_u32(field.table_oid);
                    dst.put_u16(field.column_index);
                    dst.put_u32(field.type_oid);
                    dst.put_i16(field.type_len);
                    dst.put_i32(field.type_modifier);
                    dst.put_i16(field.format_code);
                }
            }
            PgMessage::DataRow(msg) => {
                dst.put_u8(b'D');

                // Calculate length
                let mut len = 4 + 2; // Length + NumCols
                for val in &msg.values {
                    len += 4; // ColLen
                    if let Some(v) = val {
                        len += v.len();
                    }
                }

                dst.put_u32(len as u32);
                dst.put_u16(msg.values.len() as u16);

                for val in &msg.values {
                    if let Some(v) = val {
                        dst.put_i32(v.len() as i32);
                        dst.put_slice(v);
                    } else {
                        dst.put_i32(-1);
                    }
                }
            }
            PgMessage::Query(msg) => {
                dst.put_u8(b'Q');
                let len = 4 + msg.query.len() + 1;
                dst.put_u32(len as u32);
                dst.put_slice(&msg.query);
                dst.put_u8(0);
            }
            PgMessage::Parse(msg) => {
                dst.put_u8(b'P');
                let len = 4
                    + msg.statement.len()
                    + 1
                    + msg.query.len()
                    + 1
                    + 2
                    + (msg.param_types.len() * 4);
                dst.put_u32(len as u32);
                dst.put_slice(&msg.statement);
                dst.put_u8(0);
                dst.put_slice(&msg.query);
                dst.put_u8(0);
                dst.put_u16(msg.param_types.len() as u16);
                for param in &msg.param_types {
                    dst.put_u32(*param);
                }
            }
            PgMessage::Regular(msg) => {
                dst.put_u8(msg.message_type);
                dst.put_u32((msg.payload.len() + 4) as u32);
                dst.put_slice(&msg.payload);
            }
        }
        Ok(())
    }
}

/// Fails (instead of letting `bytes` panic) when fewer than `n` bytes remain.
fn need(buf: &BytesMut, n: usize, what: &str) -> Result<()> {
    if buf.remaining() < n {
        return Err(anyhow::anyhow!(
            "Malformed message: {} needs {} bytes, {} remain",
            what,
            n,
            buf.remaining()
        ));
    }
    Ok(())
}

/// Read a null-terminated C-string from the buffer, returning a zero-copy Bytes slice.
fn read_cstring_bytes(buf: &mut BytesMut) -> Result<Bytes> {
    let pos = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("Missing null terminator in C-string"))?;
    let bytes = buf.split_to(pos).freeze();
    buf.advance(1); // Skip the null terminator
    Ok(bytes)
}

/// Read a null-terminated C-string as a String (for startup parameters)
fn read_cstring(buf: &mut BytesMut) -> Result<String> {
    let bytes = read_cstring_bytes(buf)?;
    Ok(String::from_utf8(bytes.to_vec())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn test_decode_startup_message() {
        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();

        // Construct a fake startup message
        // Length (4) + Proto (4) + "user\0postgres\0\0"
        let params = b"user\0postgres\0\0";
        let len = 4 + 4 + params.len() as u32;

        buf.put_u32(len);
        buf.put_u32(196608); // Proto ver 3.0
        buf.put_slice(params);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::Startup(msg) = result {
            assert_eq!(msg.protocol_version, 196608);
            assert_eq!(
                msg.parameters[0],
                ("user".to_string(), "postgres".to_string())
            );
        } else {
            panic!("Expected Startup message");
        }
    }

    #[test]
    fn test_decode_regular_message() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false; // Simulate handshake done

        let mut buf = BytesMut::new();

        // 'Q' (Query) message
        // Type (1) + Length (4) + "SELECT 1\0"
        let query = b"SELECT 1\0";
        let len = 4 + query.len() as u32;

        buf.put_u8(b'Q');
        buf.put_u32(len);
        buf.put_slice(query);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::Query(msg) = result {
            assert_eq!(msg.query, Bytes::from_static(b"SELECT 1"));
        } else {
            panic!("Expected Query message");
        }
    }

    #[test]
    fn test_decode_row_description() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        // 'T' (RowDescription)
        // Length (4) + NumFields (2) + Field1...
        // Field1: "email"\0 + TableOID(4) + ColIdx(2) + TypeOID(4) + TypeLen(2) + TypeMod(4) + Format(2)

        let name = b"email\0";
        let field_len = name.len() + 4 + 2 + 4 + 2 + 4 + 2;
        let total_len = 4 + 2 + field_len;

        buf.put_u8(b'T');
        buf.put_u32(total_len as u32);
        buf.put_u16(1); // 1 field

        buf.put_slice(name);
        buf.put_u32(100); // Table OID
        buf.put_u16(2); // Col Index
        buf.put_u32(25); // Type OID (TEXT)
        buf.put_i16(-1); // Type Len
        buf.put_i32(-1); // Type Mod
        buf.put_i16(0); // Format (Text)

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::RowDescription(msg) = result {
            assert_eq!(msg.fields.len(), 1);
            assert_eq!(msg.fields[0].name, Bytes::from_static(b"email"));
            assert_eq!(msg.fields[0].table_oid, 100);
        } else {
            panic!("Expected RowDescription");
        }
    }

    #[test]
    fn test_decode_data_row() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        // 'D' (DataRow)
        // Length (4) + NumCols (2) + Col1...
        // Col1: Len(4) + "hello"

        let val = b"hello";
        let col_len = 4 + val.len();
        let total_len = 4 + 2 + col_len;

        buf.put_u8(b'D');
        buf.put_u32(total_len as u32);
        buf.put_u16(1); // 1 col

        buf.put_i32(val.len() as i32);
        buf.put_slice(val);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::DataRow(msg) = result {
            assert_eq!(msg.values.len(), 1);
            assert_eq!(msg.values[0].as_ref().unwrap(), &BytesMut::from(&val[..]));
        } else {
            panic!("Expected DataRow");
        }
    }

    #[test]
    fn test_decode_ssl_request() {
        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();

        // SSLRequest: Length (8) + Code (80877103)
        buf.put_u32(8);
        buf.put_u32(80877103);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        assert!(matches!(result, PgMessage::SSLRequest));
        assert!(
            codec.is_startup,
            "Should still be in startup mode after SSLRequest"
        );
    }

    #[test]
    fn test_decode_parse_message() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        let mut buf = BytesMut::new();

        // 'P' (Parse)
        let stmt = b"stmt1\0";
        let query = b"SELECT $1\0";
        let num_params = 1u16;
        let param_type = 23u32; // INT4

        let payload_len = stmt.len() + query.len() + 2 + 4;
        let total_len = 4 + payload_len;

        buf.put_u8(b'P');
        buf.put_u32(total_len as u32);
        buf.put_slice(stmt);
        buf.put_slice(query);
        buf.put_u16(num_params);
        buf.put_u32(param_type);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::Parse(msg) = result {
            assert_eq!(msg.statement, Bytes::from_static(b"stmt1"));
            assert_eq!(msg.query, Bytes::from_static(b"SELECT $1"));
            assert_eq!(msg.param_types.len(), 1);
            assert_eq!(msg.param_types[0], 23);
        } else {
            panic!("Expected Parse message");
        }
    }

    #[test]
    fn test_decode_incomplete_message() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        let mut buf = BytesMut::new();

        // Only 3 bytes, not enough for length
        buf.put_u8(b'Q');
        buf.put_u8(0);
        buf.put_u8(0);

        let result = codec.decode(&mut buf).unwrap();
        assert!(
            result.is_none(),
            "Should return None for incomplete message"
        );
    }

    #[test]
    fn test_decode_data_row_with_null() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        // DataRow with 2 cols: NULL and "data"
        let val = b"data";
        let col1_len = 4; // -1 for NULL
        let col2_len = 4 + val.len();
        let total_len = 4 + 2 + col1_len + col2_len;

        buf.put_u8(b'D');
        buf.put_u32(total_len as u32);
        buf.put_u16(2); // 2 cols

        buf.put_i32(-1); // NULL
        buf.put_i32(val.len() as i32);
        buf.put_slice(val);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::DataRow(msg) = result {
            assert_eq!(msg.values.len(), 2);
            assert!(msg.values[0].is_none(), "First value should be NULL");
            assert_eq!(msg.values[1].as_ref().unwrap(), &BytesMut::from(&val[..]));
        } else {
            panic!("Expected DataRow");
        }
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        let mut buf = BytesMut::new();

        let original_query = QueryMessage {
            query: Bytes::from_static(b"SELECT * FROM users"),
        };

        codec
            .encode(PgMessage::Query(original_query.clone()), &mut buf)
            .unwrap();
        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::Query(msg) = decoded {
            assert_eq!(msg.query, original_query.query);
        } else {
            panic!("Expected Query message");
        }
    }

    #[test]
    fn test_zero_copy_field_name() {
        // This test demonstrates zero-copy parsing for RowDescription field names.
        // The decoded field name should share the same underlying buffer as the input.
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        let field_name = b"customer_email";
        let name_with_null = b"customer_email\0";
        let field_len = name_with_null.len() + 4 + 2 + 4 + 2 + 4 + 2;
        let total_len = 4 + 2 + field_len;

        buf.put_u8(b'T');
        buf.put_u32(total_len as u32);
        buf.put_u16(1);
        buf.put_slice(name_with_null);
        buf.put_u32(0); // table_oid
        buf.put_u16(0); // column_index
        buf.put_u32(25); // type_oid (TEXT)
        buf.put_i16(-1); // type_len
        buf.put_i32(-1); // type_modifier
        buf.put_i16(0); // format_code

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::RowDescription(msg) = result {
            assert_eq!(msg.fields.len(), 1);
            // The field name is a Bytes slice - zero-copy from the original buffer
            assert_eq!(&msg.fields[0].name[..], field_name);
            // Verify it's actually using Bytes (can be cloned cheaply with reference counting)
            let cloned = msg.fields[0].name.clone();
            assert_eq!(cloned, msg.fields[0].name);
        } else {
            panic!("Expected RowDescription");
        }
    }

    #[test]
    fn test_zero_copy_data_row() {
        // DataRow values are already BytesMut/Bytes - this test verifies they remain zero-copy
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        let data = b"sensitive_value_12345";
        let col_len = 4 + data.len();
        let total_len = 4 + 2 + col_len;

        buf.put_u8(b'D');
        buf.put_u32(total_len as u32);
        buf.put_u16(1);
        buf.put_i32(data.len() as i32);
        buf.put_slice(data);

        let result = codec.decode(&mut buf).unwrap().unwrap();

        if let PgMessage::DataRow(msg) = result {
            assert_eq!(msg.values.len(), 1);
            let val = msg.values[0].as_ref().unwrap();
            assert_eq!(&val[..], data);
            // BytesMut can be cheaply converted to Bytes
            assert_eq!(val.len(), data.len());
        } else {
            panic!("Expected DataRow");
        }
    }

    #[test]
    fn test_decode_data_row_rejects_negative_non_null_length_without_panicking() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        // DataRow with one column and invalid negative length (only -1 is valid NULL marker)
        let total_len = 4 + 2 + 4;
        buf.put_u8(b'D');
        buf.put_u32(total_len as u32);
        buf.put_u16(1);
        buf.put_i32(-2);

        let result = catch_unwind(AssertUnwindSafe(|| codec.decode(&mut buf)));
        assert!(
            result.is_ok(),
            "decoder should not panic on malformed lengths"
        );
        assert!(
            result.unwrap().is_err(),
            "decoder should return an error for invalid negative lengths"
        );
    }

    #[test]
    fn test_decode_data_row_rejects_declared_length_larger_than_payload() {
        let mut codec = PostgresCodec::new();
        codec.is_startup = false;
        codec.from_server = true; // these messages are sent by the server
        let mut buf = BytesMut::new();

        // Declares 10-byte field but provides only 3 bytes.
        let payload = b"abc";
        let total_len = 4 + 2 + 4 + payload.len();
        buf.put_u8(b'D');
        buf.put_u32(total_len as u32);
        buf.put_u16(1);
        buf.put_i32(10);
        buf.put_slice(payload);

        let result = catch_unwind(AssertUnwindSafe(|| codec.decode(&mut buf)));
        assert!(
            result.is_ok(),
            "decoder should not panic on malformed lengths"
        );
        assert!(
            result.unwrap().is_err(),
            "decoder should return an error when column length exceeds remaining payload"
        );
    }

    fn client_regular() -> PostgresCodec {
        PostgresCodec {
            is_startup: false,
            from_server: false,
        }
    }

    #[test]
    fn client_describe_is_regular_message() {
        let mut codec = client_regular();
        let mut buf = BytesMut::from(&[b'D', 0, 0, 0, 6, b'S', 0][..]);
        match codec.decode(&mut buf).unwrap().unwrap() {
            PgMessage::Regular(r) => {
                assert_eq!(r.message_type, b'D');
                assert_eq!(&r.payload[..], &[b'S', 0]);
            }
            other => panic!("expected Regular, got {other:?}"),
        }
    }

    #[test]
    fn server_data_row_still_decodes() {
        let mut codec = PostgresCodec::new_upstream();
        // DataRow with one column "ab"
        let mut buf = BytesMut::from(&[b'D', 0, 0, 0, 12, 0, 1, 0, 0, 0, 2, b'a', b'b'][..]);
        match codec.decode(&mut buf).unwrap().unwrap() {
            PgMessage::DataRow(row) => assert_eq!(row.values[0].as_deref(), Some(&b"ab"[..])),
            other => panic!("expected DataRow, got {other:?}"),
        }
    }

    #[test]
    fn truncated_row_description_errors() {
        let mut codec = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'T', 0, 0, 0, 6, 0, 1][..]);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn truncated_data_row_errors() {
        let mut codec = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'D', 0, 0, 0, 5, 0][..]);
        assert!(codec.decode(&mut buf).is_err());
        let mut codec = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'D', 0, 0, 0, 6, 0, 9][..]);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn truncated_parse_errors() {
        let mut codec = client_regular();
        // statement "" + query "" then missing param count
        let mut buf = BytesMut::from(&[b'P', 0, 0, 0, 6, 0, 0][..]);
        assert!(codec.decode(&mut buf).is_err());
        // param count says 2 but no types follow
        let mut codec = client_regular();
        let mut buf = BytesMut::from(&[b'P', 0, 0, 0, 8, 0, 0, 0, 2][..]);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn regular_length_below_four_errors() {
        for len in [0u8, 3] {
            let mut codec = client_regular();
            let mut buf = BytesMut::from(&[b'Q', 0, 0, 0, len, 0, 0, 0][..]);
            assert!(codec.decode(&mut buf).is_err(), "length {len}");
        }
    }

    #[test]
    fn oversized_frame_is_rejected_without_preallocating() {
        let mut codec = client_regular();
        let mut buf = BytesMut::from(&[b'Q', 0xFF, 0xFF, 0xFF, 0xFF][..]);
        assert!(codec.decode(&mut buf).is_err());

        // A large but legal frame header must not reserve the whole frame up front.
        let mut codec = client_regular();
        let len: u32 = 500 * 1024 * 1024;
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_u32(len);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert!(
            buf.capacity() <= MAX_PREALLOC + 64,
            "capacity {}",
            buf.capacity()
        );
    }

    #[test]
    fn startup_length_bounds() {
        for len in [0u32, 7, 10_001, u32::MAX] {
            let mut codec = PostgresCodec::new();
            let mut buf = BytesMut::new();
            buf.put_u32(len);
            buf.put_u32(196608);
            assert!(codec.decode(&mut buf).is_err(), "length {len}");
        }
    }

    #[test]
    fn cancel_request_round_trip() {
        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32(16);
        buf.put_u32(80877102);
        buf.put_u32(4242);
        buf.put_u32(0xDEADBEEF);
        match codec.decode(&mut buf).unwrap().unwrap() {
            PgMessage::CancelRequest {
                process_id,
                secret_key,
            } => {
                assert_eq!(process_id, 4242);
                assert_eq!(secret_key, 0xDEADBEEF);
                let mut out = BytesMut::new();
                PostgresCodec::new_upstream()
                    .encode(
                        PgMessage::CancelRequest {
                            process_id,
                            secret_key,
                        },
                        &mut out,
                    )
                    .unwrap();
                assert_eq!(
                    &out[..],
                    &[
                        0, 0, 0, 16, 4, 210, 22, 46, 0, 0, 0x10, 0x92, 0xDE, 0xAD, 0xBE, 0xEF
                    ]
                );
            }
            other => panic!("expected CancelRequest, got {other:?}"),
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn cancel_request_with_wrong_length_errors() {
        for len in [8u32, 12, 20] {
            let mut codec = PostgresCodec::new();
            let mut buf = BytesMut::new();
            buf.put_u32(len);
            buf.put_u32(80877102);
            buf.put_bytes(0, (len as usize).saturating_sub(8));
            assert!(codec.decode(&mut buf).is_err(), "length {len}");
        }
    }

    #[test]
    fn gssenc_request_stays_in_startup_mode() {
        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32(8);
        buf.put_u32(80877104);
        assert!(matches!(
            codec.decode(&mut buf).unwrap().unwrap(),
            PgMessage::GssEncRequest
        ));
        // Next packet is still parsed as a startup packet.
        buf.put_u32(8);
        buf.put_u32(80877103);
        assert!(matches!(
            codec.decode(&mut buf).unwrap().unwrap(),
            PgMessage::SSLRequest
        ));
    }

    #[test]
    fn gssenc_request_round_trip_encoding() {
        let mut out = BytesMut::new();
        PostgresCodec::new()
            .encode(PgMessage::GssEncRequest, &mut out)
            .unwrap();
        assert_eq!(&out[..], &[0, 0, 0, 8, 4, 210, 22, 48]);
    }

    #[test]
    fn row_description_with_short_field_after_valid_name_errors() {
        let mut codec = PostgresCodec::new_upstream();
        // 1 field, name "a\0", then only 5 of the 18 fixed bytes
        let mut buf = BytesMut::new();
        buf.put_u8(b'T');
        buf.put_u32(4 + 2 + 2 + 5);
        buf.put_u16(1);
        buf.put_slice(b"a\0");
        buf.put_bytes(0, 5);
        let err = codec.decode(&mut buf).unwrap_err().to_string();
        assert!(err.contains("RowDescription field"), "{err}");
    }

    #[test]
    fn huge_declared_counts_error_cleanly() {
        let mut codec = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'D', 0, 0, 0, 6, 0xFF, 0xFF, 0, 0][..]);
        assert!(codec.decode(&mut buf).is_err());
        let mut codec = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'T', 0, 0, 0, 6, 0xFF, 0xFF][..]);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn tags_are_only_typed_in_their_own_direction() {
        // Client codec: 'T' and 'D' stay opaque.
        let mut client = client_regular();
        let mut buf = BytesMut::from(&[b'T', 0, 0, 0, 4][..]);
        assert!(matches!(
            client.decode(&mut buf).unwrap().unwrap(),
            PgMessage::Regular(r) if r.message_type == b'T'
        ));
        // Server codec: 'Q' and 'P' stay opaque.
        let mut server = PostgresCodec::new_upstream();
        let mut buf = BytesMut::from(&[b'Q', 0, 0, 0, 5, 0][..]);
        assert!(matches!(
            server.decode(&mut buf).unwrap().unwrap(),
            PgMessage::Regular(r) if r.message_type == b'Q'
        ));
    }

    #[test]
    fn startup_of_maximum_size_is_accepted_and_ssl_request_length_is_checked() {
        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32(10_000);
        buf.put_u32(196608);
        buf.put_slice(b"user\0");
        buf.put_slice(b"u\0");
        buf.put_bytes(0, 10_000 - 8 - 7); // padding: trailing NULs terminate the parameter list
        assert!(matches!(
            codec.decode(&mut buf).unwrap().unwrap(),
            PgMessage::Startup(_)
        ));

        let mut codec = PostgresCodec::new();
        let mut buf = BytesMut::new();
        buf.put_u32(12);
        buf.put_u32(80877103);
        buf.put_u32(0);
        assert!(codec.decode(&mut buf).is_err());
    }
}
