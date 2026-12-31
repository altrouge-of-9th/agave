#![cfg(feature = "agave-unstable-api")]
use {
    agave_feature_set::FeatureSet, solana_fee_structure::FeeDetails,
    solana_svm_transaction::svm_message::SVMStaticMessage,
};

/// Bools indicating the activation of features relevant
/// to the fee calculation.
// DEVELOPER NOTE:
// This struct may become empty at some point. It is preferable to keep it
// instead of removing, since fees will naturally be changed via feature-gates
// in the future. Keeping this struct will help keep things organized.
#[derive(Copy, Clone)]
pub struct FeeFeatures {}

impl From<&FeatureSet> for FeeFeatures {
    fn from(_feature_set: &FeatureSet) -> Self {
        Self {}
    }
}

/// Calculate fee for `SanitizedMessage`
pub fn calculate_fee(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    fee_features: FeeFeatures,
) -> u64 {
    calculate_fee_details(
        message,
        lamports_per_signature,
        prioritization_fee,
        fee_features,
    )
    .total_fee()
}

pub fn calculate_fee_details(
    message: &impl SVMStaticMessage,
    lamports_per_signature: u64,
    prioritization_fee: u64,
    _fee_features: FeeFeatures,
) -> FeeDetails {
    FeeDetails::new(
        calculate_signature_fee(SignatureCounts::from(message), lamports_per_signature),
        prioritization_fee,
    )
}

/// Calculate fees from signatures.
pub fn calculate_signature_fee(
    SignatureCounts {
        num_transaction_signatures,
        num_ed25519_signatures,
        num_secp256k1_signatures,
        num_secp256r1_signatures,
    }: SignatureCounts,
    lamports_per_signature: u64,
) -> u64 {
    let signature_count = num_transaction_signatures
        .saturating_add(num_ed25519_signatures)
        .saturating_add(num_secp256k1_signatures)
        .saturating_add(num_secp256r1_signatures);
    signature_count.saturating_mul(lamports_per_signature)
}

pub struct SignatureCounts {
    pub num_transaction_signatures: u64,
    pub num_ed25519_signatures: u64,
    pub num_secp256k1_signatures: u64,
    pub num_secp256r1_signatures: u64,
}

impl<Tx: SVMStaticMessage> From<&Tx> for SignatureCounts {
    fn from(message: &Tx) -> Self {
        Self {
            num_transaction_signatures: message.num_transaction_signatures(),
            num_ed25519_signatures: message.num_ed25519_signatures(),
            num_secp256k1_signatures: message.num_secp256k1_signatures(),
            num_secp256r1_signatures: message.num_secp256r1_signatures(),
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_instruction::{AccountMeta, Instruction},
        solana_message::{Message, SanitizedMessage},
        solana_pubkey::Pubkey,
        std::collections::HashSet,
    };

    fn message(instructions: &[Instruction], extra_signers: u8) -> SanitizedMessage {
        let payer = Pubkey::new_from_array([1; 32]);
        let mut instructions = instructions.to_vec();
        if let Some(first) = instructions.first_mut() {
            for signer in 0..extra_signers {
                let key = Pubkey::new_from_array([signer.saturating_add(2); 32]);
                first.accounts.push(AccountMeta::new_readonly(key, true));
            }
        }
        SanitizedMessage::try_from_legacy_message(
            Message::new(&instructions, Some(&payer)),
            &HashSet::new(),
        )
        .unwrap()
    }

    fn call(program_id: Pubkey) -> Instruction {
        Instruction::new_with_bytes(program_id, &[1], vec![])
    }

    fn signature_fee(message: &SanitizedMessage) -> u64 {
        calculate_fee_details(message, 5_000, 0, FeeFeatures {}).transaction_fee()
    }

    #[test]
    fn a_simple_vote_pays_the_signature_fee() {
        let vote = message(&[call(solana_sdk_ids::vote::ID)], 1);
        assert_eq!(signature_fee(&vote), 10_000);
    }

    #[test]
    fn a_transfer_pays_the_signature_fee() {
        let transfer = message(&[call(solana_sdk_ids::system_program::ID)], 0);
        assert_eq!(signature_fee(&transfer), 5_000);
    }

    #[test]
    fn test_calculate_signature_fee() {
        const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

        // Impossible case - 0 signatures.
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 0,
                    num_ed25519_signatures: 0,
                    num_secp256k1_signatures: 0,
                    num_secp256r1_signatures: 0,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            0
        );

        // Simple signature
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 1,
                    num_ed25519_signatures: 0,
                    num_secp256k1_signatures: 0,
                    num_secp256r1_signatures: 0,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            LAMPORTS_PER_SIGNATURE
        );

        // Pre-compile signatures.
        assert_eq!(
            calculate_signature_fee(
                SignatureCounts {
                    num_transaction_signatures: 1,
                    num_ed25519_signatures: 2,
                    num_secp256k1_signatures: 3,
                    num_secp256r1_signatures: 4,
                },
                LAMPORTS_PER_SIGNATURE,
            ),
            10 * LAMPORTS_PER_SIGNATURE
        );
    }
}
