#include "ssz.hpp"
#include <algorithm>
#include <charconv>
#include <optional>
#include <sstream>
#include <utility>

namespace n42::cl {
// consensus-specs v1.7.4. Each entry refers only to earlier entries in this schema.
Schema schema(bool minimal, bool gloas) {
    Schema types;
    const unsigned char last = minimal;
    types.network = {{0, 0, 0, last}, {3, 0, 0, last}, {6, 0, 0, last}, {7, 0, 0, last}, minimal ? UINT64_MAX : 505600,
                     minimal ? std::map<uint64_t, size_t>{{0, 9}} : std::map<uint64_t, size_t>{{364032, 9}, {412672, 15}, {419072, 21}}};
    auto add = [&](const char* name, Type t) {
        if (t.kind == scalar || t.kind == boolean) t.fixed = t.limit;
        if (t.kind == bits) t.fixed = (t.limit + 7) / 8;
        if (t.kind == vector) t.fixed = t.limit * t.fields.front()->fixed;
        if (t.kind == container) for (auto f : t.fields) {
            if (!f->fixed) { t.fixed = 0; break; }
            t.fixed += f->fixed;
        }
        return &types.emplace(name, std::move(t)).first->second;
    };
    auto AggregationBits = add("AggregationBits", Type{bitlist, minimal ? 8192u : 131072u, {}, gloas});
    auto CommitteeBits = add("CommitteeBits", Type{bits, minimal ? 4u : 64u, {}});
    auto JustificationBits = add("JustificationBits", Type{bits, 4, {}});
    auto Uint64 = add("Uint64", Type{scalar, 8, {}});
    auto ExecutionPayloadAvailability = add("ExecutionPayloadAvailability", Type{bits, minimal ? 64u : 8192u, {}});
    auto Byte = add("Byte", Type{scalar, 1, {}});
    auto Boolean = add("Boolean", Type{boolean, 1, {}});
    auto Uint8 = add("Uint8", Type{scalar, 1, {}});
    auto Cell = add("Cell", Type{vector, 2048, {Byte}});
    auto CellsBitList = add("CellsBitList", Type{bitlist, 4096, {}, gloas});
    auto ExtraData = add("ExtraData", Type{list_type, 32, {Byte}});
    auto Uint256 = add("Uint256", Type{scalar, 32, {}});
    auto LogsBloom = add("LogsBloom", Type{vector, 256, {Byte}});
    auto PayloadTimelinessCommitteeBits = add("PayloadTimelinessCommitteeBits", Type{bits, minimal ? 16u : 512u,
        {}});
    auto SyncCommitteeBits = add("SyncCommitteeBits", Type{bits, minimal ? 32u : 512u, {}});
    auto SyncSubcommitteeBits = add("SyncSubcommitteeBits", Type{bits, minimal ? 8u : 128u, {}});
    auto BuilderIndex = add("BuilderIndex", *Uint64);
    auto ColumnIndex = add("ColumnIndex", *Uint64);
    auto CommitteeIndex = add("CommitteeIndex", *Uint64);
    auto Epoch = add("Epoch", *Uint64);
    auto Gwei = add("Gwei", *Uint64);
    auto InactivityScores = add("InactivityScores", gloas ? Type{list_type, SIZE_MAX, {Uint64}, true} :
        Type{list_type, 1099511627776, {Uint64}});
    auto RowIndex = add("RowIndex", *Uint64);
    auto Slot = add("Slot", *Uint64);
    auto ValidatorIndex = add("ValidatorIndex", *Uint64);
    auto WithdrawalIndex = add("WithdrawalIndex", *Uint64);
    auto BlockAccessList = add("BlockAccessList", Type{list_type, SIZE_MAX, {Byte}, true});
    auto Bytes20 = add("Bytes20", Type{vector, 20, {Byte}});
    auto Bytes32 = add("Bytes32", Type{vector, 32, {Byte}});
    auto Bytes4 = add("Bytes4", Type{vector, 4, {Byte}});
    auto Bytes48 = add("Bytes48", Type{vector, 48, {Byte}});
    auto Bytes96 = add("Bytes96", Type{vector, 96, {Byte}});
    auto Transaction = add("Transaction", gloas ? Type{list_type, SIZE_MAX, {Byte}, true} : Type{list_type,
        1073741824, {Byte}});
    auto ParticipationFlags = add("ParticipationFlags", *Uint8);
    auto DataColumn = add("DataColumn", Type{list_type, 4096, {Cell}, gloas});
    add("PartialDataColumnPartsMetadata", Type{container, 0, {CellsBitList, CellsBitList}});
    auto DataColumnIndices = add("DataColumnIndices", Type{list_type, 128, {ColumnIndex}});
    auto Balances = add("Balances", gloas ? Type{list_type, SIZE_MAX, {Gwei}, true} : Type{list_type, 1099511627776,
        {Gwei}});
    auto Slashings = add("Slashings", Type{vector, minimal ? 64u : 8192u, {Gwei}});
    add("SyncAggregatorSelectionData", Type{container, 0, {Slot, Uint64}});
    auto AttestingIndices = add("AttestingIndices", Type{list_type, minimal ? 8192u : 131072u, {ValidatorIndex},
        gloas});
    auto PayloadTimelinessCommittee = add("PayloadTimelinessCommittee", Type{vector, minimal ? 16u : 512u,
        {ValidatorIndex}});
    auto PayloadTimelinessCommitteeIndices = add("PayloadTimelinessCommitteeIndices", Type{list_type, minimal ? 16u
        : 512u, {ValidatorIndex}});
    auto PendingConsolidation = add("PendingConsolidation", Type{container, 0, {ValidatorIndex, ValidatorIndex}});
    auto PendingPartialWithdrawal = add("PendingPartialWithdrawal", Type{container, 0, {ValidatorIndex, Gwei,
        Epoch}});
    auto ProposerLookahead = add("ProposerLookahead", Type{vector, minimal ? 16u : 64u, {ValidatorIndex}});
    auto VoluntaryExit = add("VoluntaryExit", Type{container, 0, {Epoch, ValidatorIndex}});
    auto ExecutionAddress = add("ExecutionAddress", *Bytes20);
    auto CurrentSyncCommitteeBranch = add("CurrentSyncCommitteeBranch", gloas ? Type{vector, 11, {Bytes32}} :
        Type{vector, 6, {Bytes32}});
    auto DepositProof = add("DepositProof", Type{vector, 33, {Bytes32}});
    auto Domain = add("Domain", *Bytes32);
    auto ExecutionBranch = add("ExecutionBranch", gloas ? Type{vector, 11, {Bytes32}} : Type{vector, 4, {Bytes32}});
    auto FinalityBranch = add("FinalityBranch", gloas ? Type{vector, 9, {Bytes32}} : Type{vector, 7, {Bytes32}});
    auto Hash32 = add("Hash32", *Bytes32);
    auto KZGCommitmentsInclusionProof = add("KZGCommitmentsInclusionProof", Type{vector, 4, {Bytes32}});
    auto NextSyncCommitteeBranch = add("NextSyncCommitteeBranch", gloas ? Type{vector, 11, {Bytes32}} : Type{vector,
        6, {Bytes32}});
    auto RandaoMixes = add("RandaoMixes", Type{vector, minimal ? 64u : 65536u, {Bytes32}});
    auto Root = add("Root", *Bytes32);
    auto VersionedHash = add("VersionedHash", *Bytes32);
    auto Version = add("Version", *Bytes4);
    auto BLSPubkey = add("BLSPubkey", *Bytes48);
    auto KZGCommitment = add("KZGCommitment", *Bytes48);
    auto KZGProof = add("KZGProof", *Bytes48);
    auto BLSSignature = add("BLSSignature", *Bytes96);
    auto Transactions = add("Transactions", Type{list_type, 1048576, {Transaction}, gloas});
    auto EpochParticipation = add("EpochParticipation", gloas ? Type{list_type, SIZE_MAX, {ParticipationFlags},
        true} : Type{list_type, 1099511627776, {ParticipationFlags}});
    auto PayloadTimelinessCommitteeWindow = add("PayloadTimelinessCommitteeWindow", Type{vector, minimal ? 24u :
        96u, {PayloadTimelinessCommittee}});
    auto PendingConsolidations = add("PendingConsolidations", gloas ? Type{list_type, SIZE_MAX,
        {PendingConsolidation}, true} : Type{list_type, minimal ? 64u : 262144u, {PendingConsolidation}});
    auto PendingPartialWithdrawals = add("PendingPartialWithdrawals", gloas ? Type{list_type, SIZE_MAX,
        {PendingPartialWithdrawal}, true} : Type{list_type, minimal ? 64u : 134217728u,
        {PendingPartialWithdrawal}});
    auto BuilderPendingWithdrawal = add("BuilderPendingWithdrawal", Type{container, 0, {ExecutionAddress, Gwei,
        BuilderIndex}});
    auto Withdrawal = add("Withdrawal", Type{container, 0, {WithdrawalIndex, ValidatorIndex, ExecutionAddress,
        Gwei}});
    add("PowBlock", Type{container, 0, {Hash32, Hash32, Uint256}});
    auto BeaconBlockHeader = add("BeaconBlockHeader", Type{container, 0, {Slot, ValidatorIndex, Root, Root, Root}});
    auto BlockRoots = add("BlockRoots", Type{vector, minimal ? 64u : 8192u, {Root}});
    auto Checkpoint = add("Checkpoint", Type{container, 0, {Epoch, Root}});
    add("DataColumnsByRootIdentifier", Type{container, 0, {Root, DataColumnIndices}});
    add("Eth1Block", Type{container, 0, {Uint64, Root, Uint64}});
    auto Eth1Data = add("Eth1Data", Type{container, 0, {Root, Uint64, Hash32}});
    auto ExecutionPayloadHeader = add("ExecutionPayloadHeader", Type{container, 0, {Hash32, ExecutionAddress,
        Bytes32, Bytes32, LogsBloom, Bytes32, Uint64, Uint64, Uint64, Uint64, ExtraData, Uint256, Hash32, Root,
        Root, Uint64, Uint64}});
    auto HistoricalRoots = add("HistoricalRoots", Type{list_type, 16777216, {Root}});
    auto HistoricalSummary = add("HistoricalSummary", Type{container, 0, {Root, Root}});
    add("PartialDataColumnGroupID", gloas ? Type{container, 0, {Root, Slot}} : Type{container, 0, {Root}});
    auto PayloadAttestationData = add("PayloadAttestationData", Type{container, 0, {Root, Slot, Boolean, Boolean}});
    auto ProposerPreferences = add("ProposerPreferences", Type{container, 0, {Root, Slot, ValidatorIndex,
        ExecutionAddress, Uint64}});
    add("SigningData", Type{container, 0, {Root, Domain}});
    auto StateRoots = add("StateRoots", Type{vector, minimal ? 64u : 8192u, {Root}});
    auto VersionedHashes = add("VersionedHashes", Type{list_type, 4096, {VersionedHash}});
    auto Fork = add("Fork", Type{container, 0, {Version, Version, Epoch}});
    add("ForkData", Type{container, 0, {Version, Root}});
    auto BLSToExecutionChange = add("BLSToExecutionChange", Type{container, 0, {ValidatorIndex, BLSPubkey,
        ExecutionAddress}});
    auto Builder = add("Builder", Type{container, 0, {BLSPubkey, Uint8, ExecutionAddress, Gwei, Epoch, Epoch}});
    auto BuilderExitRequest = add("BuilderExitRequest", Type{container, 0, {ExecutionAddress, BLSPubkey}});
    auto ConsolidationRequest = add("ConsolidationRequest", Type{container, 0, {ExecutionAddress, BLSPubkey,
        BLSPubkey}});
    add("DepositMessage", Type{container, 0, {BLSPubkey, Bytes32, Gwei}});
    auto SyncCommitteePubkeys = add("SyncCommitteePubkeys", Type{vector, minimal ? 32u : 512u, {BLSPubkey}});
    auto Validator = add("Validator", Type{container, 0, {BLSPubkey, Bytes32, Gwei, Boolean, Epoch, Epoch, Epoch,
        Epoch}});
    auto WithdrawalRequest = add("WithdrawalRequest", Type{container, 0, {ExecutionAddress, BLSPubkey, Gwei}});
    auto BlobKZGCommitments = add("BlobKZGCommitments", Type{list_type, 4096, {KZGCommitment}, gloas});
    auto KZGProofs = add("KZGProofs", Type{list_type, 4096, {KZGProof}, gloas});
    add("MatrixEntry", Type{container, 0, {Cell, KZGProof, ColumnIndex, RowIndex}});
    auto BuilderDepositRequest = add("BuilderDepositRequest", Type{container, 0, {BLSPubkey, Bytes32, Gwei,
        BLSSignature}});
    auto DepositData = add("DepositData", Type{container, 0, {BLSPubkey, Bytes32, Gwei, BLSSignature}});
    auto DepositRequest = add("DepositRequest", Type{container, 0, {BLSPubkey, Bytes32, Gwei, BLSSignature,
        Uint64}});
    auto PendingDeposit = add("PendingDeposit", Type{container, 0, {BLSPubkey, Bytes32, Gwei, BLSSignature, Slot}});
    auto SignedVoluntaryExit = add("SignedVoluntaryExit", Type{container, 0, {VoluntaryExit, BLSSignature}});
    auto SyncAggregate = add("SyncAggregate", Type{container, 0, {SyncCommitteeBits, BLSSignature}});
    auto SyncCommitteeContribution = add("SyncCommitteeContribution", Type{container, 0, {Slot, Root, Uint64,
        SyncSubcommitteeBits, BLSSignature}});
    add("SyncCommitteeMessage", Type{container, 0, {Slot, Root, ValidatorIndex, BLSSignature}});
    auto BuilderPendingPayment = add("BuilderPendingPayment", Type{container, 0, {Gwei, BuilderPendingWithdrawal,
        ValidatorIndex}});
    auto BuilderPendingWithdrawals = add("BuilderPendingWithdrawals", Type{list_type, SIZE_MAX,
        {BuilderPendingWithdrawal}, true});
    auto Withdrawals = add("Withdrawals", Type{list_type, minimal ? 4u : 16u, {Withdrawal}, gloas});
    auto SignedBeaconBlockHeader = add("SignedBeaconBlockHeader", Type{container, 0, {BeaconBlockHeader,
        BLSSignature}});
    auto AttestationData = add("AttestationData", Type{container, 0, {Slot, CommitteeIndex, Root, Checkpoint,
        Checkpoint}});
    auto Eth1DataVotes = add("Eth1DataVotes", Type{list_type, minimal ? 32u : 2048u, {Eth1Data}});
    auto LightClientHeader = add("LightClientHeader", gloas ? Type{container, 0, {BeaconBlockHeader, Hash32,
        ExecutionBranch}} : Type{container, 0, {BeaconBlockHeader, ExecutionPayloadHeader, ExecutionBranch}});
    auto HistoricalSummaries = add("HistoricalSummaries", Type{list_type, 16777216, {HistoricalSummary}});
    add("IndexedPayloadAttestation", Type{container, 0, {PayloadTimelinessCommitteeIndices, PayloadAttestationData,
        BLSSignature}, true});
    auto PayloadAttestation = add("PayloadAttestation", Type{container, 0, {PayloadTimelinessCommitteeBits,
        PayloadAttestationData, BLSSignature}, true});
    add("PayloadAttestationMessage", Type{container, 0, {ValidatorIndex, PayloadAttestationData, BLSSignature}});
    add("SignedProposerPreferences", Type{container, 0, {ProposerPreferences, BLSSignature}});
    auto SignedBLSToExecutionChange = add("SignedBLSToExecutionChange", Type{container, 0, {BLSToExecutionChange,
        BLSSignature}});
    auto Builders = add("Builders", Type{list_type, SIZE_MAX, {Builder}, true});
    auto BuilderExitRequests = add("BuilderExitRequests", Type{list_type, 16, {BuilderExitRequest}, true});
    auto ConsolidationRequests = add("ConsolidationRequests", Type{list_type, 2, {ConsolidationRequest}, gloas});
    auto SyncCommittee = add("SyncCommittee", Type{container, 0, {SyncCommitteePubkeys, BLSPubkey}});
    auto Validators = add("Validators", gloas ? Type{list_type, SIZE_MAX, {Validator}, true} : Type{list_type,
        1099511627776, {Validator}});
    auto WithdrawalRequests = add("WithdrawalRequests", Type{list_type, 16, {WithdrawalRequest}, gloas});
    auto ExecutionPayloadBid = add("ExecutionPayloadBid", Type{container, 0, {Hash32, Root, Hash32, Bytes32,
        ExecutionAddress, Uint64, BuilderIndex, Slot, Gwei, Gwei, BlobKZGCommitments, Root}, true});
    auto BuilderDepositRequests = add("BuilderDepositRequests", Type{list_type, 64, {BuilderDepositRequest}, true});
    auto Deposit = add("Deposit", Type{container, 0, {DepositProof, DepositData}});
    auto DepositRequests = add("DepositRequests", gloas ? Type{list_type, SIZE_MAX, {DepositRequest}, true} :
        Type{list_type, 8192, {DepositRequest}});
    auto PendingDeposits = add("PendingDeposits", gloas ? Type{list_type, SIZE_MAX, {PendingDeposit}, true} :
        Type{list_type, 134217728, {PendingDeposit}});
    auto VoluntaryExits = add("VoluntaryExits", Type{list_type, 16, {SignedVoluntaryExit}, gloas});
    auto ContributionAndProof = add("ContributionAndProof", Type{container, 0, {ValidatorIndex,
        SyncCommitteeContribution, BLSSignature}});
    auto BuilderPendingPayments = add("BuilderPendingPayments", Type{vector, minimal ? 16u : 64u,
        {BuilderPendingPayment}});
    auto ExecutionPayload = add("ExecutionPayload", gloas ? Type{container, 0, {Hash32, ExecutionAddress, Bytes32,
        Bytes32, LogsBloom, Bytes32, Uint64, Uint64, Uint64, Uint64, ExtraData, Uint256, Hash32, Transactions,
        Withdrawals, Uint64, Uint64, BlockAccessList, Uint64}, true} : Type{container, 0, {Hash32, ExecutionAddress,
        Bytes32, Bytes32, LogsBloom, Bytes32, Uint64, Uint64, Uint64, Uint64, ExtraData, Uint256, Hash32,
        Transactions, Withdrawals, Uint64, Uint64}});
    add("DataColumnSidecar", gloas ? Type{container, 0, {ColumnIndex, DataColumn, KZGProofs, Slot, Root}} :
        Type{container, 0, {ColumnIndex, DataColumn, BlobKZGCommitments, KZGProofs, SignedBeaconBlockHeader,
        KZGCommitmentsInclusionProof}});
    auto PartialDataColumnHeader = add("PartialDataColumnHeader", Type{container, 0, {BlobKZGCommitments,
        SignedBeaconBlockHeader, KZGCommitmentsInclusionProof}});
    auto ProposerSlashing = add("ProposerSlashing", Type{container, 0, {SignedBeaconBlockHeader,
        SignedBeaconBlockHeader}});
    auto Attestation = add("Attestation", Type{container, 0, {AggregationBits, AttestationData, BLSSignature,
        CommitteeBits}, gloas});
    auto IndexedAttestation = add("IndexedAttestation", Type{container, 0, {AttestingIndices, AttestationData,
        BLSSignature}, gloas});
    add("SingleAttestation", Type{container, 0, {CommitteeIndex, ValidatorIndex, AttestationData, BLSSignature}});
    add("LightClientFinalityUpdate", Type{container, 0, {LightClientHeader, LightClientHeader, FinalityBranch,
        SyncAggregate, Slot}});
    add("LightClientOptimisticUpdate", Type{container, 0, {LightClientHeader, SyncAggregate, Slot}});
    auto PayloadAttestations = add("PayloadAttestations", Type{list_type, 4, {PayloadAttestation}, true});
    auto BLSToExecutionChanges = add("BLSToExecutionChanges", Type{list_type, 16, {SignedBLSToExecutionChange},
        gloas});
    add("LightClientBootstrap", Type{container, 0, {LightClientHeader, SyncCommittee, CurrentSyncCommitteeBranch}});
    add("LightClientUpdate", Type{container, 0, {LightClientHeader, SyncCommittee, NextSyncCommitteeBranch,
        LightClientHeader, FinalityBranch, SyncAggregate, Slot}});
    auto SignedExecutionPayloadBid = add("SignedExecutionPayloadBid", Type{container, 0, {ExecutionPayloadBid,
        BLSSignature}});
    auto Deposits = add("Deposits", gloas ? Type{list_type, 0, {Deposit}, true} : Type{list_type, 16, {Deposit}});
    auto ExecutionRequests = add("ExecutionRequests", gloas ? Type{container, 0, {DepositRequests,
        WithdrawalRequests, ConsolidationRequests, BuilderDepositRequests, BuilderExitRequests}, true} :
        Type{container, 0, {DepositRequests, WithdrawalRequests, ConsolidationRequests}});
    add("SignedContributionAndProof", Type{container, 0, {ContributionAndProof, BLSSignature}});
    add("BeaconState", gloas ? Type{container, 0, {Uint64, Root, Slot, Fork, BeaconBlockHeader, BlockRoots,
        StateRoots, HistoricalRoots, Eth1Data, Eth1DataVotes, Uint64, Validators, Balances, RandaoMixes, Slashings,
        EpochParticipation, EpochParticipation, JustificationBits, Checkpoint, Checkpoint, Checkpoint,
        InactivityScores, SyncCommittee, SyncCommittee, Hash32, WithdrawalIndex, ValidatorIndex,
        HistoricalSummaries, Uint64, Gwei, Gwei, Epoch, Gwei, Epoch, PendingDeposits, PendingPartialWithdrawals,
        PendingConsolidations, ProposerLookahead, Builders, BuilderIndex, ExecutionPayloadAvailability,
        BuilderPendingPayments, BuilderPendingWithdrawals, ExecutionPayloadBid, Withdrawals,
        PayloadTimelinessCommitteeWindow}, true} : Type{container, 0, {Uint64, Root, Slot, Fork, BeaconBlockHeader,
        BlockRoots, StateRoots, HistoricalRoots, Eth1Data, Eth1DataVotes, Uint64, Validators, Balances, RandaoMixes,
        Slashings, EpochParticipation, EpochParticipation, JustificationBits, Checkpoint, Checkpoint, Checkpoint,
        InactivityScores, SyncCommittee, SyncCommittee, ExecutionPayloadHeader, WithdrawalIndex, ValidatorIndex,
        HistoricalSummaries, Uint64, Gwei, Gwei, Epoch, Gwei, Epoch, PendingDeposits, PendingPartialWithdrawals,
        PendingConsolidations, ProposerLookahead}});
    auto OptionalPartialDataColumnHeader = add("OptionalPartialDataColumnHeader", Type{list_type, 1,
        {PartialDataColumnHeader}});
    auto ProposerSlashings = add("ProposerSlashings", Type{list_type, 16, {ProposerSlashing}, gloas});
    auto AggregateAndProof = add("AggregateAndProof", Type{container, 0, {ValidatorIndex, Attestation,
        BLSSignature}});
    auto Attestations = add("Attestations", Type{list_type, 8, {Attestation}, gloas});
    auto AttesterSlashing = add("AttesterSlashing", Type{container, 0, {IndexedAttestation, IndexedAttestation}});
    auto ExecutionPayloadEnvelope = add("ExecutionPayloadEnvelope", Type{container, 0, {ExecutionPayload,
        ExecutionRequests, BuilderIndex, Root, Root}, true});
    add("NewPayloadRequest", Type{container, 0, {ExecutionPayload, VersionedHashes, Root, ExecutionRequests},
        gloas});
    add("PartialDataColumnSidecar", gloas ? Type{container, 0, {CellsBitList, DataColumn, KZGProofs}} :
        Type{container, 0, {CellsBitList, DataColumn, KZGProofs, OptionalPartialDataColumnHeader}});
    add("SignedAggregateAndProof", Type{container, 0, {AggregateAndProof, BLSSignature}});
    auto AttesterSlashings = add("AttesterSlashings", Type{list_type, 1, {AttesterSlashing}, gloas});
    add("SignedExecutionPayloadEnvelope", Type{container, 0, {ExecutionPayloadEnvelope, BLSSignature}});
    auto BeaconBlockBody = add("BeaconBlockBody", gloas ? Type{container, 0, {BLSSignature, Eth1Data, Bytes32,
        ProposerSlashings, AttesterSlashings, Attestations, Deposits, VoluntaryExits, SyncAggregate,
        BLSToExecutionChanges, SignedExecutionPayloadBid, PayloadAttestations, ExecutionRequests}, true} :
        Type{container, 0, {BLSSignature, Eth1Data, Bytes32, ProposerSlashings, AttesterSlashings, Attestations,
        Deposits, VoluntaryExits, SyncAggregate, ExecutionPayload, BLSToExecutionChanges, BlobKZGCommitments,
        ExecutionRequests}});
    auto BeaconBlock = add("BeaconBlock", Type{container, 0, {Slot, ValidatorIndex, Root, Root, BeaconBlockBody}});
    add("SignedBeaconBlock", Type{container, 0, {BeaconBlock, BLSSignature}});
    return types;
}

// The flat keys of a network's config.yaml, and the one list in it that is needed.
Network read_network(std::istream& config, Network out) {
    auto number = [](std::string_view text) {
        uint64_t value{};
        const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (ec != std::errc{} || end != text.data() + text.size()) throw std::invalid_argument("network config: number");
        return value;
    };
    const std::map<std::string_view, ForkVersion*> versions{{"GENESIS_FORK_VERSION", &out.genesis}, {"CAPELLA_FORK_VERSION", &out.capella},
                                                            {"FULU_FORK_VERSION", &out.fulu}, {"GLOAS_FORK_VERSION", &out.gloas}};
    std::map<uint64_t, size_t> schedule;
    std::optional<uint64_t> electra, limit, epoch, blobs;
    bool listed = false;
    auto end_item = [&] {
        if (epoch.has_value() != blobs.has_value()) throw std::invalid_argument("network config: blob schedule");
        if (epoch) schedule[*epoch] = *blobs;
        epoch.reset();
        blobs.reset();
    };
    for (std::string line; std::getline(config, line);) {
        line.erase(std::min(line.find('#'), line.size()));
        std::istringstream words(line);
        std::string key, value;
        words >> key;
        if (key == "-") {
            end_item();
            words >> key;
        } else if (!line.empty() && line[0] != ' ' && !key.empty()) listed = key == "BLOB_SCHEDULE:";
        if (key.empty() || key.back() != ':' || !(words >> value)) continue;
        key.pop_back();
        std::erase(value, '\'');
        std::erase(value, '"');
        if (listed && key == "EPOCH") epoch = number(value);
        else if (listed && key == "MAX_BLOBS_PER_BLOCK") blobs = number(value);
        else if (key == "GLOAS_FORK_EPOCH") out.gloas_epoch = number(value);
        else if (key == "ELECTRA_FORK_EPOCH") electra = number(value);
        else if (key == "MAX_BLOBS_PER_BLOCK_ELECTRA") limit = number(value);
        else if (const auto it = versions.find(key); it != versions.end()) {
            const auto bytes = unhex(value);
            if (bytes.size() != it->second->size()) throw std::invalid_argument("network config: fork version");
            std::ranges::copy(bytes, it->second->begin());
        }
    }
    end_item();
    if (electra && limit) schedule.try_emplace(*electra, *limit);
    if (!schedule.empty()) out.blobs = std::move(schedule);
    return out;
}
}
