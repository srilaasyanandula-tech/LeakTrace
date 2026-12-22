// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title LeakTrace
/// @notice Stores document fingerprints and investigation audit events.
/// @dev Public testnet prototype. No PDFs or employee names are stored on-chain.
contract LeakTrace {
    struct Distribution {
        bytes32 fileHash;
        bytes32 recipientCommitment;
        uint256 registeredAt;
        address registeredBy;
        bool exists;
    }

    mapping(bytes32 => Distribution) private distributions;

    event DistributionRegistered(
        bytes32 indexed distributionId,
        bytes32 fileHash,
        bytes32 recipientCommitment,
        address indexed registeredBy,
        uint256 timestamp
    );

    event InvestigationRecorded(
        bytes32 indexed distributionId,
        bytes32 uploadedFileHash,
        bool exactHashMatch,
        address indexed investigator,
        uint256 timestamp
    );

    function registerDistribution(
        bytes32 distributionId,
        bytes32 fileHash,
        bytes32 recipientCommitment
    ) external {
        require(!distributions[distributionId].exists, "Distribution already exists");
        distributions[distributionId] = Distribution({
            fileHash: fileHash,
            recipientCommitment: recipientCommitment,
            registeredAt: block.timestamp,
            registeredBy: msg.sender,
            exists: true
        });
        emit DistributionRegistered(
            distributionId, fileHash, recipientCommitment, msg.sender, block.timestamp
        );
    }

    function getDistribution(bytes32 distributionId)
        external view
        returns (bytes32 fileHash, bytes32 recipientCommitment, uint256 registeredAt, address registeredBy, bool exists)
    {
        Distribution memory d = distributions[distributionId];
        return (d.fileHash, d.recipientCommitment, d.registeredAt, d.registeredBy, d.exists);
    }

    function recordInvestigation(
        bytes32 distributionId,
        bytes32 uploadedFileHash,
        bool exactHashMatch
    ) external {
        require(distributions[distributionId].exists, "Unknown distribution");
        emit InvestigationRecorded(
            distributionId, uploadedFileHash, exactHashMatch, msg.sender, block.timestamp
        );
    }
}
