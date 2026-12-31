//! A small gRPC client for the enforcer `ValidatorService`. It holds only the
//! messages that the BMM view reads, so Agave needs no proto build step.

use {
    crate::{BlockHash, Commitment, Deposit, M6id},
    tonic::{codegen::http::uri::PathAndQuery, transport::Channel},
    tonic_prost::ProstCodec,
};

/// The consensus limit of a serialized eCash block, as in
/// `MAX_BLOCK_SERIALIZED_SIZE` of the enforcer.
const MAX_ECASH_BLOCK_BYTES: usize = 4_000_000;

/// The largest reply that the client decodes. The peg data of one block
/// carries each byte of the block at most twice, as hex.
pub(crate) const MAX_REPLY_BYTES: usize = 2 * MAX_ECASH_BLOCK_BYTES + (1 << 20);

#[derive(Debug, thiserror::Error)]
pub enum EnforcerError {
    #[error("cannot connect to the enforcer at {url}: {source}")]
    Connect {
        url: String,
        source: tonic::transport::Error,
    },
    #[error("the enforcer URL {0} is not valid")]
    BadUrl(String),
    #[error("the enforcer call {call} failed: {source}")]
    Call {
        call: &'static str,
        source: tonic::Status,
    },
    #[error("the enforcer reply to {call} has no {field}")]
    MissingField {
        call: &'static str,
        field: &'static str,
    },
    #[error("the enforcer does not know block {0}")]
    BlockNotFound(String),
    #[error("the enforcer gave an h* that is not 32 bytes of hex: {0}")]
    BadCommitment(String),
    #[error("the enforcer gave a block hash that is not 32 bytes of hex: {0}")]
    BadBlockHash(String),
    #[error("the enforcer gave a deposit address that is not hex: {0}")]
    BadDepositAddress(String),
    #[error("the enforcer gave an M6ID that is not 32 bytes of hex: {0}")]
    BadM6id(String),
}

impl EnforcerError {
    /// True when the reply was larger than `MAX_REPLY_BYTES`.
    pub fn is_reply_too_large(&self) -> bool {
        matches!(self, Self::Call { source, .. } if source.code() == tonic::Code::OutOfRange)
    }
}

/// google.protobuf.StringValue
#[derive(Clone, PartialEq, prost::Message)]
pub struct StringValue {
    #[prost(string, tag = "1")]
    pub value: String,
}

/// google.protobuf.UInt32Value
#[derive(Clone, PartialEq, prost::Message)]
pub struct UInt32Value {
    #[prost(uint32, tag = "1")]
    pub value: u32,
}

/// google.protobuf.UInt64Value
#[derive(Clone, PartialEq, prost::Message)]
pub struct UInt64Value {
    #[prost(uint64, tag = "1")]
    pub value: u64,
}

/// cusf.common.v1.ReverseHex and cusf.common.v1.ConsensusHex share this shape.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HexValue {
    #[prost(message, optional, tag = "1")]
    pub hex: Option<StringValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetChainTipRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BlockHeaderInfo {
    #[prost(message, optional, tag = "1")]
    pub block_hash: Option<HexValue>,
    #[prost(message, optional, tag = "2")]
    pub prev_block_hash: Option<HexValue>,
    #[prost(uint32, tag = "3")]
    pub height: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetChainTipResponse {
    #[prost(message, optional, tag = "1")]
    pub block_header_info: Option<BlockHeaderInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetBlockHeaderInfoRequest {
    #[prost(message, optional, tag = "1")]
    pub block_hash: Option<HexValue>,
    #[prost(uint32, optional, tag = "2")]
    pub max_ancestors: Option<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetBlockHeaderInfoResponse {
    #[prost(message, repeated, tag = "1")]
    pub header_infos: Vec<BlockHeaderInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetBmmHStarCommitmentRequest {
    #[prost(message, optional, tag = "1")]
    pub block_hash: Option<HexValue>,
    #[prost(message, optional, tag = "2")]
    pub sidechain_id: Option<UInt32Value>,
    #[prost(uint32, optional, tag = "3")]
    pub max_ancestors: Option<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct OptionalCommitment {
    #[prost(message, optional, tag = "1")]
    pub commitment: Option<HexValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CommitmentReply {
    #[prost(message, optional, tag = "1")]
    pub commitment: Option<HexValue>,
    /// Newest first.
    #[prost(message, repeated, tag = "2")]
    pub ancestor_commitments: Vec<OptionalCommitment>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BlockNotFoundError {
    #[prost(message, optional, tag = "1")]
    pub block_hash: Option<HexValue>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum CommitmentResult {
    #[prost(message, tag = "1")]
    BlockNotFound(BlockNotFoundError),
    #[prost(message, tag = "2")]
    Commitment(CommitmentReply),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetBmmHStarCommitmentResponse {
    #[prost(oneof = "CommitmentResult", tags = "1, 2")]
    pub result: Option<CommitmentResult>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetTwoWayPegDataRequest {
    #[prost(message, optional, tag = "1")]
    pub sidechain_id: Option<UInt32Value>,
    #[prost(message, optional, tag = "2")]
    pub start_block_hash: Option<HexValue>,
    #[prost(message, optional, tag = "3")]
    pub end_block_hash: Option<HexValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DepositOutput {
    #[prost(message, optional, tag = "2")]
    pub address: Option<HexValue>,
    #[prost(message, optional, tag = "3")]
    pub value_sats: Option<UInt64Value>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DepositMessage {
    #[prost(message, optional, tag = "1")]
    pub sequence_number: Option<UInt64Value>,
    #[prost(message, optional, tag = "3")]
    pub output: Option<DepositOutput>,
}

/// One event of a `BlockInfo`. The enforcer sends a oneof of a deposit and a
/// withdrawal bundle event.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BlockEvent {
    #[prost(message, optional, tag = "1")]
    pub deposit: Option<DepositMessage>,
    #[prost(message, optional, tag = "2")]
    pub withdrawal_bundle: Option<BundleMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Empty {}

/// The oneof of `WithdrawalBundleEvent.Event`. This reads only which case it is.
#[derive(Clone, PartialEq, prost::Message)]
pub struct BundleEventKind {
    #[prost(message, optional, tag = "1")]
    pub failed: Option<Empty>,
    #[prost(message, optional, tag = "2")]
    pub succeeded: Option<Empty>,
    #[prost(message, optional, tag = "3")]
    pub submitted: Option<Empty>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BundleMessage {
    #[prost(message, optional, tag = "1")]
    pub m6id: Option<HexValue>,
    #[prost(message, optional, tag = "2")]
    pub event: Option<BundleEventKind>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BlockInfo {
    #[prost(message, repeated, tag = "2")]
    pub events: Vec<BlockEvent>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PegDataItem {
    #[prost(message, optional, tag = "1")]
    pub block_header_info: Option<BlockHeaderInfo>,
    #[prost(message, optional, tag = "2")]
    pub block_info: Option<BlockInfo>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetTwoWayPegDataResponse {
    #[prost(message, repeated, tag = "1")]
    pub blocks: Vec<PegDataItem>,
}

/// An eCash block, named by its hash in the reversed hex of the enforcer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub hash: String,
    pub prev_hash: String,
    pub height: u64,
}

/// Reads the reversed hex of the enforcer into the internal byte order.
pub fn decode_block_hash(text: &str) -> Result<BlockHash, EnforcerError> {
    let mut bytes = hex::decode(text).map_err(|_| EnforcerError::BadBlockHash(text.to_owned()))?;
    bytes.reverse();
    bytes
        .try_into()
        .map_err(|_| EnforcerError::BadBlockHash(text.to_owned()))
}

pub struct Enforcer {
    grpc: tonic::client::Grpc<Channel>,
}

impl Enforcer {
    pub async fn connect(url: &str) -> Result<Self, EnforcerError> {
        let endpoint = Channel::from_shared(url.to_owned())
            .map_err(|_| EnforcerError::BadUrl(url.to_owned()))?;
        let channel = endpoint
            .connect()
            .await
            .map_err(|source| EnforcerError::Connect {
                url: url.to_owned(),
                source,
            })?;
        Ok(Self {
            grpc: tonic::client::Grpc::new(channel).max_decoding_message_size(MAX_REPLY_BYTES),
        })
    }

    async fn unary<Request, Response>(
        &mut self,
        call: &'static str,
        path: &'static str,
        request: Request,
    ) -> Result<Response, EnforcerError>
    where
        Request: prost::Message + Send + Sync + 'static,
        Response: prost::Message + Default + Send + Sync + 'static,
    {
        self.grpc
            .ready()
            .await
            .map_err(|source| EnforcerError::Call {
                call,
                source: tonic::Status::unavailable(source.to_string()),
            })?;
        self.grpc
            .unary(
                tonic::Request::new(request),
                PathAndQuery::from_static(path),
                ProstCodec::<Request, Response>::default(),
            )
            .await
            .map(tonic::Response::into_inner)
            .map_err(|source| EnforcerError::Call { call, source })
    }

    pub async fn chain_tip(&mut self) -> Result<Header, EnforcerError> {
        let response: GetChainTipResponse = self
            .unary(
                "GetChainTip",
                "/cusf.mainchain.v1.ValidatorService/GetChainTip",
                GetChainTipRequest {},
            )
            .await?;
        let info = response
            .block_header_info
            .ok_or(EnforcerError::MissingField {
                call: "GetChainTip",
                field: "block_header_info",
            })?;
        header(info, "GetChainTip")
    }

    /// The header of `block_hash` and up to `max_ancestors` of its ancestors.
    pub async fn headers(
        &mut self,
        block_hash: &str,
        max_ancestors: u32,
    ) -> Result<Vec<Header>, EnforcerError> {
        let response: GetBlockHeaderInfoResponse = self
            .unary(
                "GetBlockHeaderInfo",
                "/cusf.mainchain.v1.ValidatorService/GetBlockHeaderInfo",
                GetBlockHeaderInfoRequest {
                    block_hash: Some(hex_value(block_hash)),
                    max_ancestors: Some(max_ancestors),
                },
            )
            .await?;
        response
            .header_infos
            .into_iter()
            .map(|info| header(info, "GetBlockHeaderInfo"))
            .collect()
    }

    /// The h* of `block_hash` for the sidechain, then the h* of up to
    /// `max_ancestors` ancestors, newest first.
    pub async fn commitments(
        &mut self,
        block_hash: &str,
        sidechain_slot: u8,
        max_ancestors: u32,
    ) -> Result<Vec<Option<Commitment>>, EnforcerError> {
        let response: GetBmmHStarCommitmentResponse = self
            .unary(
                "GetBmmHStarCommitment",
                "/cusf.mainchain.v1.ValidatorService/GetBmmHStarCommitment",
                GetBmmHStarCommitmentRequest {
                    block_hash: Some(hex_value(block_hash)),
                    sidechain_id: Some(UInt32Value {
                        value: u32::from(sidechain_slot),
                    }),
                    max_ancestors: Some(max_ancestors),
                },
            )
            .await?;
        match response.result {
            Some(CommitmentResult::Commitment(found)) => {
                let mut commitments =
                    Vec::with_capacity(found.ancestor_commitments.len().saturating_add(1));
                commitments.push(decode_commitment(found.commitment)?);
                for ancestor in found.ancestor_commitments {
                    commitments.push(decode_commitment(ancestor.commitment)?);
                }
                Ok(commitments)
            }
            Some(CommitmentResult::BlockNotFound(_)) => {
                Err(EnforcerError::BlockNotFound(block_hash.to_owned()))
            }
            None => Err(EnforcerError::MissingField {
                call: "GetBmmHStarCommitment",
                field: "result",
            }),
        }
    }
}

impl Enforcer {
    /// The deposits and the paid M6IDs of each block after `start` (when set)
    /// up to `end`, both in reversed hex, per block hash. The enforcer leaves
    /// out a block without an event for the sidechain.
    pub async fn deposits(
        &mut self,
        sidechain_slot: u8,
        start: Option<&str>,
        end: &str,
    ) -> Result<Vec<(BlockHash, Vec<Deposit>, Vec<M6id>)>, EnforcerError> {
        const CALL: &str = "GetTwoWayPegData";
        let response: GetTwoWayPegDataResponse = self
            .unary(
                CALL,
                "/cusf.mainchain.v1.ValidatorService/GetTwoWayPegData",
                GetTwoWayPegDataRequest {
                    sidechain_id: Some(UInt32Value {
                        value: u32::from(sidechain_slot),
                    }),
                    start_block_hash: start.map(hex_value),
                    end_block_hash: Some(hex_value(end)),
                },
            )
            .await?;
        response
            .blocks
            .into_iter()
            .map(|item| {
                let info = item.block_header_info.ok_or(EnforcerError::MissingField {
                    call: CALL,
                    field: "block_header_info",
                })?;
                let hash = decode_block_hash(&header(info, CALL)?.hash)?;
                let (deposits, paid) = block_events(item.block_info)?;
                Ok((hash, deposits, paid))
            })
            .collect()
    }
}

fn deposit(message: DepositMessage) -> Result<Deposit, EnforcerError> {
    const CALL: &str = "GetTwoWayPegData";
    let missing = |field| EnforcerError::MissingField { call: CALL, field };
    let output = message.output.ok_or(missing("deposit.output"))?;
    let text = hex_text(output.address).ok_or(missing("deposit.output.address"))?;
    let address = hex::decode(&text).map_err(|_| EnforcerError::BadDepositAddress(text))?;
    Ok(Deposit {
        sequence_number: message
            .sequence_number
            .ok_or(missing("deposit.sequence_number"))?
            .value,
        value_sats: output
            .value_sats
            .ok_or(missing("deposit.output.value_sats"))?
            .value,
        address,
    })
}

/// The deposits and the M6IDs of the Succeeded bundle events of a block.
fn block_events(info: Option<BlockInfo>) -> Result<(Vec<Deposit>, Vec<M6id>), EnforcerError> {
    let mut deposits = Vec::new();
    let mut paid = Vec::new();
    for event in info.map(|info| info.events).unwrap_or_default() {
        if let Some(message) = event.deposit {
            deposits.push(deposit(message)?);
        }
        if let Some(bundle) = event.withdrawal_bundle
            && bundle.event.is_some_and(|kind| kind.succeeded.is_some())
        {
            paid.push(decode_m6id(bundle.m6id)?);
        }
    }
    Ok((deposits, paid))
}

/// Reads a ConsensusHex M6ID in its own byte order.
fn decode_m6id(value: Option<HexValue>) -> Result<M6id, EnforcerError> {
    let text = hex_text(value).ok_or(EnforcerError::MissingField {
        call: "GetTwoWayPegData",
        field: "withdrawal_bundle.m6id",
    })?;
    hex::decode(&text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(EnforcerError::BadM6id(text))
}

fn hex_value(text: &str) -> HexValue {
    HexValue {
        hex: Some(StringValue {
            value: text.to_owned(),
        }),
    }
}

fn hex_text(value: Option<HexValue>) -> Option<String> {
    value.and_then(|value| value.hex).map(|hex| hex.value)
}

fn header(info: BlockHeaderInfo, call: &'static str) -> Result<Header, EnforcerError> {
    Ok(Header {
        hash: hex_text(info.block_hash).ok_or(EnforcerError::MissingField {
            call,
            field: "block_hash",
        })?,
        prev_hash: hex_text(info.prev_block_hash).ok_or(EnforcerError::MissingField {
            call,
            field: "prev_block_hash",
        })?,
        height: u64::from(info.height),
    })
}

/// Reads a ConsensusHex h*, which holds the bytes in the order of the coinbase.
pub fn decode_commitment(value: Option<HexValue>) -> Result<Option<Commitment>, EnforcerError> {
    let Some(text) = hex_text(value) else {
        return Ok(None);
    };
    let bytes = hex::decode(&text).map_err(|_| EnforcerError::BadCommitment(text.clone()))?;
    let commitment: Commitment = bytes
        .try_into()
        .map_err(|_| EnforcerError::BadCommitment(text))?;
    Ok(Some(commitment))
}

#[cfg(test)]
pub(crate) mod fake {
    use {
        super::*,
        crate::Block,
        std::{
            convert::Infallible,
            sync::Arc,
            task::{Context, Poll},
        },
        tonic::{
            body::Body,
            codegen::{BoxFuture, Service, http},
            transport::server::TcpIncoming,
        },
    };

    /// An enforcer that answers only `GetTwoWayPegData`, for the blocks of
    /// its chain from low to high.
    #[derive(Clone)]
    struct PegData(Arc<Vec<(u64, Block)>>);

    impl PegData {
        fn reply(
            &self,
            request: GetTwoWayPegDataRequest,
        ) -> Result<tonic::Response<GetTwoWayPegDataResponse>, tonic::Status> {
            let index_of = |value: Option<HexValue>, child: bool| {
                let text = hex_text(value).ok_or(tonic::Status::invalid_argument("no hash"))?;
                let hash = decode_block_hash(&text)
                    .map_err(|error| tonic::Status::invalid_argument(error.to_string()))?;
                self.0
                    .iter()
                    .position(|(_, block)| hash == if child { block.prev_hash } else { block.hash })
                    .ok_or(tonic::Status::not_found(text))
            };
            let first = match request.start_block_hash {
                Some(start) => index_of(Some(start), true)?,
                None => 0,
            };
            let last = index_of(request.end_block_hash, false)?;
            let blocks = self.0[first..=last]
                .iter()
                .filter(|(_, block)| !block.deposits.is_empty() || !block.paid.is_empty())
                .map(|(height, block)| PegDataItem {
                    block_header_info: Some(BlockHeaderInfo {
                        block_hash: Some(hex_value(&reverse_hex(&block.hash))),
                        prev_block_hash: Some(hex_value(&reverse_hex(&block.prev_hash))),
                        height: u32::try_from(*height).unwrap(),
                    }),
                    block_info: Some(BlockInfo {
                        events: block
                            .deposits
                            .iter()
                            .map(|deposit| BlockEvent {
                                deposit: Some(DepositMessage {
                                    sequence_number: Some(UInt64Value {
                                        value: deposit.sequence_number,
                                    }),
                                    output: Some(DepositOutput {
                                        address: Some(hex_value(&hex::encode(&deposit.address))),
                                        value_sats: Some(UInt64Value {
                                            value: deposit.value_sats,
                                        }),
                                    }),
                                }),
                                withdrawal_bundle: None,
                            })
                            .chain(block.paid.iter().map(|m6id| BlockEvent {
                                deposit: None,
                                withdrawal_bundle: Some(BundleMessage {
                                    m6id: Some(hex_value(&hex::encode(m6id))),
                                    event: Some(BundleEventKind {
                                        succeeded: Some(Empty {}),
                                        ..BundleEventKind::default()
                                    }),
                                }),
                            }))
                            .collect(),
                    }),
                })
                .collect();
            Ok(tonic::Response::new(GetTwoWayPegDataResponse { blocks }))
        }
    }

    impl tonic::server::UnaryService<GetTwoWayPegDataRequest> for PegData {
        type Response = GetTwoWayPegDataResponse;
        type Future = std::future::Ready<Result<tonic::Response<Self::Response>, tonic::Status>>;

        fn call(&mut self, request: tonic::Request<GetTwoWayPegDataRequest>) -> Self::Future {
            std::future::ready(self.reply(request.into_inner()))
        }
    }

    impl Service<http::Request<Body>> for PegData {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: http::Request<Body>) -> Self::Future {
            let service = self.clone();
            Box::pin(async move {
                let mut grpc = tonic::server::Grpc::new(ProstCodec::<
                    GetTwoWayPegDataResponse,
                    GetTwoWayPegDataRequest,
                >::default());
                Ok(grpc.unary(service, request).await)
            })
        }
    }

    /// A block hash in the reversed hex of the enforcer.
    pub(crate) fn reverse_hex(hash: &BlockHash) -> String {
        hex::encode(hash.iter().rev().copied().collect::<Vec<_>>())
    }

    /// Starts an enforcer for `chain` on a free local port, and gives its URL.
    pub(crate) fn serve(chain: Vec<(u64, Block)>) -> String {
        let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let url = format!("http://{}", incoming.local_addr().unwrap());
        tokio::spawn(
            tonic::transport::Server::builder()
                .serve_with_incoming(PegData(Arc::new(chain)), incoming),
        );
        url
    }
}

#[cfg(test)]
mod tests {
    use {super::*, prost::Message as _};

    #[test]
    fn a_missing_commitment_reads_as_none() {
        assert_eq!(decode_commitment(None).unwrap(), None);
        assert_eq!(
            decode_commitment(Some(HexValue { hex: None })).unwrap(),
            None
        );
    }

    #[test]
    fn a_hex_commitment_keeps_its_byte_order() {
        let mut expected = [0u8; 32];
        expected[0] = 0xab;
        expected[31] = 0x01;
        let text = hex::encode(expected);
        assert_eq!(
            decode_commitment(Some(hex_value(&text))).unwrap(),
            Some(expected)
        );
    }

    #[test]
    fn a_block_hash_reads_in_the_internal_byte_order() {
        let mut text = "00".repeat(31);
        text.push_str("ab");
        let hash = decode_block_hash(&text).unwrap();
        assert_eq!(hash[0], 0xab);
        assert_eq!(hash[31], 0x00);
        assert!(decode_block_hash("abcd").is_err());
    }

    #[test]
    fn the_deposits_and_the_paid_bundles_read_from_the_wire() {
        // Field numbers from cusf/mainchain/v1/validator.proto.
        #[derive(Clone, PartialEq, prost::Message)]
        struct WireSucceeded {
            #[prost(message, optional, tag = "1")]
            sequence_number: Option<UInt64Value>,
            #[prost(message, optional, tag = "2")]
            transaction: Option<HexValue>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct WireKind {
            #[prost(message, optional, tag = "1")]
            failed: Option<Empty>,
            #[prost(message, optional, tag = "2")]
            succeeded: Option<WireSucceeded>,
            #[prost(message, optional, tag = "3")]
            submitted: Option<Empty>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct WireBundle {
            #[prost(message, optional, tag = "1")]
            m6id: Option<HexValue>,
            #[prost(message, optional, tag = "2")]
            event: Option<WireKind>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct WireEvent {
            #[prost(message, optional, tag = "1")]
            deposit: Option<DepositMessage>,
            #[prost(message, optional, tag = "2")]
            bundle: Option<WireBundle>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct WireInfo {
            #[prost(message, optional, tag = "1")]
            bmm_commitment: Option<HexValue>,
            #[prost(message, repeated, tag = "2")]
            events: Vec<WireEvent>,
        }
        let bundle = |byte: u8, kind: WireKind| WireEvent {
            deposit: None,
            bundle: Some(WireBundle {
                m6id: Some(hex_value(&hex::encode([byte; 32]))),
                event: Some(kind),
            }),
        };
        let mut m6id = [0x33; 32];
        m6id[0] = 0x01;
        let wire = WireInfo {
            bmm_commitment: Some(hex_value(&"11".repeat(32))),
            events: vec![
                bundle(
                    0x22,
                    WireKind {
                        failed: Some(Empty {}),
                        ..WireKind::default()
                    },
                ),
                bundle(
                    0x44,
                    WireKind {
                        submitted: Some(Empty {}),
                        ..WireKind::default()
                    },
                ),
                WireEvent {
                    deposit: None,
                    bundle: Some(WireBundle {
                        m6id: Some(hex_value(&hex::encode(m6id))),
                        event: Some(WireKind {
                            succeeded: Some(WireSucceeded {
                                sequence_number: Some(UInt64Value { value: 3 }),
                                transaction: Some(hex_value("00ff")),
                            }),
                            ..WireKind::default()
                        }),
                    }),
                },
                WireEvent {
                    deposit: Some(DepositMessage {
                        sequence_number: Some(UInt64Value { value: 9 }),
                        output: Some(DepositOutput {
                            address: Some(hex_value("6162")),
                            value_sats: Some(UInt64Value { value: 5000 }),
                        }),
                    }),
                    bundle: None,
                },
            ],
        };
        let info = BlockInfo::decode(wire.encode_to_vec().as_slice()).unwrap();
        let (deposits, paid) = block_events(Some(info)).unwrap();
        assert_eq!(
            deposits,
            vec![Deposit {
                sequence_number: 9,
                value_sats: 5000,
                address: b"ab".to_vec(),
            }]
        );
        assert_eq!(paid, vec![m6id]);
        assert!(matches!(
            decode_m6id(Some(hex_value("abcd"))),
            Err(EnforcerError::BadM6id(_))
        ));
    }

    #[test]
    fn a_short_commitment_fails() {
        assert!(decode_commitment(Some(hex_value("abcd"))).is_err());
    }

    #[test]
    fn the_commitment_reply_decodes_from_the_wire() {
        // Field numbers from cusf/mainchain/v1/validator.proto.
        let reply = GetBmmHStarCommitmentResponse {
            result: Some(CommitmentResult::Commitment(CommitmentReply {
                commitment: Some(hex_value(&"11".repeat(32))),
                ancestor_commitments: vec![
                    OptionalCommitment { commitment: None },
                    OptionalCommitment {
                        commitment: Some(hex_value(&"22".repeat(32))),
                    },
                ],
            })),
        };
        let bytes = reply.encode_to_vec();
        let decoded = GetBmmHStarCommitmentResponse::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded, reply);
    }

    fn deposit_of(len: usize) -> Deposit {
        Deposit {
            sequence_number: 1,
            value_sats: 5000,
            address: vec![b'a'; len],
        }
    }

    fn block_with(byte: u8, deposits: Vec<Deposit>) -> crate::Block {
        crate::Block {
            hash: [byte; 32],
            prev_hash: [byte.wrapping_sub(1); 32],
            commitment: None,
            deposits: deposits.into(),
            paid: std::sync::Arc::from([]),
        }
    }

    #[tokio::test]
    async fn a_deposit_reply_above_four_mib_reads() {
        let big = deposit_of(2_200_000);
        let url = fake::serve(vec![(1, block_with(1, vec![big.clone()]))]);
        let mut enforcer = Enforcer::connect(&url).await.unwrap();
        let read = enforcer
            .deposits(
                8,
                Some(&fake::reverse_hex(&[0; 32])),
                &fake::reverse_hex(&[1; 32]),
            )
            .await
            .unwrap();
        assert_eq!(read, vec![([1; 32], vec![big], vec![])]);
    }

    #[tokio::test]
    async fn the_reply_for_a_block_of_the_largest_size_reads() {
        let big = deposit_of(MAX_ECASH_BLOCK_BYTES);
        let url = fake::serve(vec![(1, block_with(1, vec![big.clone()]))]);
        let mut enforcer = Enforcer::connect(&url).await.unwrap();
        let read = enforcer
            .deposits(8, None, &fake::reverse_hex(&[1; 32]))
            .await
            .unwrap();
        assert_eq!(read, vec![([1; 32], vec![big], vec![])]);
    }

    #[tokio::test]
    async fn a_reply_above_the_limit_fails_as_too_large() {
        let url = fake::serve(vec![
            (1, block_with(1, vec![deposit_of(MAX_ECASH_BLOCK_BYTES)])),
            (2, block_with(2, vec![deposit_of(MAX_ECASH_BLOCK_BYTES)])),
        ]);
        let mut enforcer = Enforcer::connect(&url).await.unwrap();
        let error = enforcer
            .deposits(8, None, &fake::reverse_hex(&[2; 32]))
            .await
            .unwrap_err();
        assert!(error.is_reply_too_large(), "{error}");
        assert!(!EnforcerError::BlockNotFound(String::new()).is_reply_too_large());
    }
}
