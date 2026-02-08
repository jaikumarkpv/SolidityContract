// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title CertificateRegistry
 * @notice Blockchain-backed certificate issuance + verification with:
 *  - University registration (by Admin)
 *  - Deterministic certificate ID derived from pdfHash
 *  - On-chain proof storage (pdfHash + metaHash)
 *  - Revocation support
 *  - Public verification reads
 */
contract CertificateRegistry {
    // -----------------------------
    // Roles
    // -----------------------------
    address public admin;

    mapping(address => bool) public isUniversity; // Issuer whitelist

    // -----------------------------
    // Certificate Data
    // -----------------------------
    struct Certificate {
        address issuer;     // University wallet that issued it
        bytes32 pdfHash;    // SHA-256(PDF_bytes) stored as bytes32
        bytes32 metaHash;   // SHA-256(canonicalMetaString)
        uint256 issuedAt;   // block timestamp
        bool revoked;       // revocation flag
    }

    /**
     * @dev Primary index: pdfHash => Certificate.
     * We use pdfHash because it is the strongest unique anchor for a given PDF.
     */
    mapping(bytes32 => Certificate) private certificatesByPdfHash;

    /**
     * @dev Additional index: certId (6 bytes = 12 hex chars) => pdfHash.
     * certId is derived from pdfHash for deterministic identity.
     */
    mapping(bytes6 => bytes32) private pdfHashByCertId;

    // -----------------------------
    // Events
    // -----------------------------
    event UniversityRegistered(address indexed university);
    event UniversityRemoved(address indexed university);

    event CertificateIssued(
        bytes32 indexed pdfHash,
        bytes6 indexed certId,
        address indexed issuer,
        bytes32 metaHash,
        uint256 issuedAt
    );

    event CertificateRevoked(
        bytes32 indexed pdfHash,
        bytes6 indexed certId,
        address indexed issuer,
        uint256 revokedAt
    );

    // -----------------------------
    // Modifiers
    // -----------------------------
    modifier onlyAdmin() {
        require(msg.sender == admin, "Not admin");
        _;
    }

    modifier onlyUniversity() {
        require(isUniversity[msg.sender], "Not university");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    // -----------------------------
    // Admin Functions
    // -----------------------------

    /**
     * @notice Register a university wallet address as authorized issuer.
     */
    function registerUniversity(address university) external onlyAdmin {
        require(university != address(0), "Zero address");
        require(!isUniversity[university], "Already registered");
        isUniversity[university] = true;
        emit UniversityRegistered(university);
    }

    /**
     * @notice Remove a university wallet from authorized issuers.
     */
    function removeUniversity(address university) external onlyAdmin {
        require(isUniversity[university], "Not registered");
        isUniversity[university] = false;
        emit UniversityRemoved(university);
    }

    /**
     * @notice Transfer admin ownership (optional governance).
     */
    function transferAdmin(address newAdmin) external onlyAdmin {
        require(newAdmin != address(0), "Zero address");
        admin = newAdmin;
    }

    // -----------------------------
    // Core Issuance Functions
    // -----------------------------

    /**
     * @notice Issue a certificate by storing immutable proof on-chain.
     *
     * @dev The system derives a deterministic certId from pdfHash:
     * certId = first 6 bytes of pdfHash = 12 hex characters.
     *
     * @param pdfHash SHA-256(PDF_bytes) represented as bytes32
     * @param metaHash SHA-256(canonicalMetaString) represented as bytes32
     */
    function issueCertificate(bytes32 pdfHash, bytes32 metaHash) external onlyUniversity {
        require(pdfHash != bytes32(0), "Invalid pdfHash");
        require(metaHash != bytes32(0), "Invalid metaHash");

        // Ensure no duplicate issuance for the same pdfHash
        Certificate storage existing = certificatesByPdfHash[pdfHash];
        require(existing.issuer == address(0), "Certificate already exists");

        bytes6 certId = _deriveCertId(pdfHash);

        // certId collision protection (extremely unlikely, but handled)
        bytes32 mappedPdf = pdfHashByCertId[certId];
        require(mappedPdf == bytes32(0), "certId collision");

        certificatesByPdfHash[pdfHash] = Certificate({
            issuer: msg.sender,
            pdfHash: pdfHash,
            metaHash: metaHash,
            issuedAt: block.timestamp,
            revoked: false
        });

        pdfHashByCertId[certId] = pdfHash;

        emit CertificateIssued(pdfHash, certId, msg.sender, metaHash, block.timestamp);
    }

    /**
     * @notice Revoke an issued certificate. Only the original issuer can revoke it.
     * @param pdfHash The SHA-256 hash of the certificate PDF
     */
    function revokeCertificate(bytes32 pdfHash) external onlyUniversity {
        Certificate storage cert = certificatesByPdfHash[pdfHash];
        require(cert.issuer != address(0), "Certificate not found");
        require(cert.issuer == msg.sender, "Not issuer of certificate");
        require(!cert.revoked, "Already revoked");

        cert.revoked = true;

        bytes6 certId = _deriveCertId(pdfHash);
        emit CertificateRevoked(pdfHash, certId, msg.sender, block.timestamp);
    }

    // -----------------------------
    // Public Verification (Read-Only)
    // -----------------------------

    /**
     * @notice Verify by pdfHash (upload mode).
     * Returns full proof details needed for transparency.
     */
    function getCertificateByPdfHash(bytes32 pdfHash)
        external
        view
        returns (
            bool exists,
            address issuer,
            bytes6 certId,
            bytes32 storedPdfHash,
            bytes32 storedMetaHash,
            uint256 issuedAt,
            bool revoked
        )
    {
        Certificate memory cert = certificatesByPdfHash[pdfHash];
        if (cert.issuer == address(0)) {
            return (false, address(0), bytes6(0), bytes32(0), bytes32(0), 0, false);
        }

        return (
            true,
            cert.issuer,
            _deriveCertId(pdfHash),
            cert.pdfHash,
            cert.metaHash,
            cert.issuedAt,
            cert.revoked
        );
    }

    /**
     * @notice Verify by certId (QR/search mode without upload).
     */
    function getCertificateByCertId(bytes6 certId)
        external
        view
        returns (
            bool exists,
            bytes32 pdfHash,
            address issuer,
            bytes32 storedMetaHash,
            uint256 issuedAt,
            bool revoked
        )
    {
        bytes32 mapped = pdfHashByCertId[certId];
        if (mapped == bytes32(0)) {
            return (false, bytes32(0), address(0), bytes32(0), 0, false);
        }

        Certificate memory cert = certificatesByPdfHash[mapped];
        // Defensive: even if mapping exists, ensure cert exists
        if (cert.issuer == address(0)) {
            return (false, bytes32(0), address(0), bytes32(0), 0, false);
        }

        return (
            true,
            mapped,
            cert.issuer,
            cert.metaHash,
            cert.issuedAt,
            cert.revoked
        );
    }

    /**
     * @notice Helper to check revocation quickly.
     */
    function isRevoked(bytes32 pdfHash) external view returns (bool) {
        Certificate memory cert = certificatesByPdfHash[pdfHash];
        require(cert.issuer != address(0), "Certificate not found");
        return cert.revoked;
    }

    /**
     * @notice Returns the derived certId from pdfHash.
     */
    function deriveCertId(bytes32 pdfHash) external pure returns (bytes6) {
        return _deriveCertId(pdfHash);
    }

    // -----------------------------
    // Internal Helpers
    // -----------------------------

    /**
     * @dev Derive certId from pdfHash:
     * first 6 bytes (12 hex chars).
     */
    function _deriveCertId(bytes32 pdfHash) internal pure returns (bytes6) {
        return bytes6(pdfHash);
    }
}


