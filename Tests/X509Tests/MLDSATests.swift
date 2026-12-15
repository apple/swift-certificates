//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCertificates open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftCertificates project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCertificates project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import Foundation
import SwiftASN1
import Testing
@testable import X509

@Suite
struct MLDSATests {
    struct Vector: Sendable, CustomTestStringConvertible {
        var name: String
        var signatureAlgorithm: Certificate.SignatureAlgorithm
        var generateKeyPair: @Sendable () throws -> (Certificate.PrivateKey, Certificate.PublicKey)

        var testDescription: String { self.name }

        func pem(_ field: String) throws -> String {
            try MLDSATests.pem(self.name, field)
        }
    }

    static func pem(_ name: String, _ field: String) throws -> String {
        let url = try #require(
            Bundle.module.url(
                forResource: "\(name).\(field)",
                withExtension: "pem",
                subdirectory: "ML-DSA Vectors"
            )
        )
        return try String(contentsOf: url, encoding: .utf8)
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    static var vectors: [Vector] {
        [
            Vector(name: "ML-DSA-65", signatureAlgorithm: .mldsa65) {
                let key = try MLDSA65.PrivateKey()
                return (Certificate.PrivateKey(key), Certificate.PublicKey(key.publicKey))
            },
            Vector(name: "ML-DSA-87", signatureAlgorithm: .mldsa87) {
                let key = try MLDSA87.PrivateKey()
                return (Certificate.PrivateKey(key), Certificate.PublicKey(key.publicKey))
            },
        ]
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testRFCCertificateKeyVerifiesOnlyGenuineSignature(vector: Vector) throws {
        let certificate = try Certificate(pemEncoded: vector.pem("x5c"))
        var tamperedBytes = certificate.signature.rawRepresentation
        tamperedBytes[0] ^= 0x01
        let tamperedSignature = try Certificate.Signature(
            signatureAlgorithm: vector.signatureAlgorithm,
            signatureBytes: ASN1BitString(bytes: tamperedBytes[...])
        )
        let ecdsaSignature = try Certificate.PrivateKey(P256.Signing.PrivateKey())
            .sign(bytes: certificate.tbsCertificateBytes, signatureAlgorithm: .ecdsaWithSHA256)
        #expect(certificate.signatureAlgorithm == vector.signatureAlgorithm)
        #expect(certificate.publicKey.isValidSignature(certificate.signature, for: certificate))
        #expect(!certificate.publicKey.isValidSignature(tamperedSignature, for: certificate))
        #expect(!certificate.publicKey.isValidSignature(ecdsaSignature, for: certificate))
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testRFCPrivateKeyMatchesCertificatePublicKey(vector: Vector) throws {
        let privateKey = try Certificate.PrivateKey(pemEncoded: vector.pem("sk_pkcs8"))
        let certificate = try Certificate(pemEncoded: vector.pem("x5c"))
        #expect(privateKey.publicKey == certificate.publicKey)
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testRFCPrivateKeyPKCS8RoundTripIsLossless(vector: Vector) throws {
        let pemDocument = try PEMDocument(pemString: vector.pem("sk_pkcs8"))
        let privateKey = try Certificate.PrivateKey(pemDocument: pemDocument)
        #expect(try privateKey.serializeAsPEM().derBytes == pemDocument.derBytes)
        #expect(try Certificate.PrivateKey(pemDocument: privateKey.serializeAsPEM()) == privateKey)
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testRFCSignatureRoundTripsThroughRawRepresentation(vector: Vector) throws {
        let certificate = try Certificate(pemEncoded: vector.pem("x5c"))
        let signature = try Certificate.Signature(
            signatureAlgorithm: vector.signatureAlgorithm,
            signatureBytes: ASN1BitString(bytes: ArraySlice(certificate.signature.rawRepresentation))
        )
        #expect(signature == certificate.signature)
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testSignatureOverRawBytesVerifies(vector: Vector) throws {
        let (privateKey, publicKey) = try vector.generateKeyPair()
        let algorithm = vector.signatureAlgorithm
        let bytes = Array("TLS 1.3, server CertificateVerify".utf8)
        let rawSignature = try privateKey.sign(bytes: bytes, signatureAlgorithm: algorithm).rawRepresentation
        #expect(publicKey.isValidSignature(rawSignature, for: bytes, signatureAlgorithm: algorithm))
        #expect(!publicKey.isValidSignature(rawSignature, for: bytes.dropLast(), signatureAlgorithm: algorithm))
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testOtherSignatureAlgorithmIsRejected(vector: Vector) throws {
        let (privateKey, publicKey) = try vector.generateKeyPair()
        let algorithm = vector.signatureAlgorithm
        let bytes = Array("TLS 1.3, server CertificateVerify".utf8)
        let rawSignature = try privateKey.sign(bytes: bytes, signatureAlgorithm: algorithm).rawRepresentation
        #expect(privateKey.supportedSignatureAlgorithms == [algorithm])
        #expect(!publicKey.isValidSignature(rawSignature, for: bytes, signatureAlgorithm: .ecdsaWithSHA256))
        #expect(throws: CertificateError.self) {
            try privateKey.sign(bytes: bytes, signatureAlgorithm: .ecdsaWithSHA256)
        }
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testVerifierAcceptsOnlyChainsSignedByRoot(vector: Vector) async throws {
        let (rootPrivateKey, rootPublicKey) = try vector.generateKeyPair()
        let (impostorPrivateKey, _) = try vector.generateKeyPair()
        let (_, leafPublicKey) = try vector.generateKeyPair()
        let rootName = try DistinguishedName { CommonName("ML-DSA Root") }
        let now = Date()
        let issuedRoot = try Certificate(
            version: .v3,
            serialNumber: .init(),
            publicKey: rootPublicKey,
            notValidBefore: now - 3600,
            notValidAfter: now + 3600,
            issuer: rootName,
            subject: rootName,
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                KeyUsage(keyCertSign: true)
            },
            issuerPrivateKey: rootPrivateKey
        )
        func issueLeaf(signedBy issuerPrivateKey: Certificate.PrivateKey) throws -> Certificate {
            let leaf = try Certificate(
                version: .v3,
                serialNumber: .init(),
                publicKey: leafPublicKey,
                notValidBefore: now - 3600,
                notValidAfter: now + 3600,
                issuer: rootName,
                subject: try DistinguishedName { CommonName("localhost") },
                extensions: Certificate.Extensions {},
                issuerPrivateKey: issuerPrivateKey
            )
            return try Certificate(derEncoded: leaf.serializeAsPEM().derBytes)
        }
        let root = try Certificate(derEncoded: issuedRoot.serializeAsPEM().derBytes)
        let leaf = try issueLeaf(signedBy: rootPrivateKey)
        let forgedLeaf = try issueLeaf(signedBy: impostorPrivateKey)

        var verifier = Verifier(rootCertificates: CertificateStore([root])) { RFC5280Policy() }
        let result = await verifier.validate(leaf: leaf, intermediates: CertificateStore())
        let forgedResult = await verifier.validate(leaf: forgedLeaf, intermediates: CertificateStore())

        guard case .validCertificate(let chain) = result else {
            Issue.record("Failed to validate: \(result)")
            return
        }
        #expect(Array(chain) == [leaf, root])
        guard case .couldNotValidate = forgedResult else {
            Issue.record("Validated a leaf signed by an untrusted key: \(forgedResult)")
            return
        }
    }

    @Test
    func testSignatureWithPaddingBitsIsRejected() {
        #expect(throws: CertificateError.self) {
            try Certificate.Signature(
                signatureAlgorithm: .mldsa65,
                signatureBytes: ASN1BitString(bytes: [0x02], paddingBits: 1)
            )
        }
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testPublicKeyWithNullParametersIsRejected(vector: Vector) throws {
        let certificate = try Certificate(pemEncoded: vector.pem("x5c"))
        let spki = SubjectPublicKeyInfo(
            algorithmIdentifier: AlgorithmIdentifier(
                algorithm: AlgorithmIdentifier(vector.signatureAlgorithm).algorithm,
                parameters: try ASN1Any(erasing: ASN1Null())
            ),
            key: ASN1BitString(bytes: certificate.publicKey.subjectPublicKeyInfoBytes)
        )
        var serializer = DER.Serializer()
        try serializer.serialize(spki)
        #expect(throws: CertificateError.self) { try Certificate.PublicKey(derEncoded: serializer.serializedBytes) }
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test
    func testPrivateKeyInBothFormIsRejected() throws {
        let privateKeyPEM = try Self.pem("ML-DSA-65", "both_pkcs8")
        #expect(throws: CertificateError.self) { try Certificate.PrivateKey(pemEncoded: privateKeyPEM) }
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
    @Test(arguments: Self.vectors)
    func testCSRRoundTripVerifies(vector: Vector) throws {
        let (privateKey, publicKey) = try vector.generateKeyPair()
        let csr = try CertificateSigningRequest(
            version: .v1,
            subject: try DistinguishedName { CommonName("localhost") },
            privateKey: privateKey,
            attributes: CertificateSigningRequest.Attributes()
        )
        var serializer = DER.Serializer()
        try serializer.serialize(csr)
        let parsedCSR = try CertificateSigningRequest(derEncoded: serializer.serializedBytes)
        #expect(parsedCSR.signatureAlgorithm == vector.signatureAlgorithm)
        #expect(parsedCSR.publicKey == publicKey)
        #expect(parsedCSR.publicKey.isValidSignature(parsedCSR.signature, for: parsedCSR))
    }
}
