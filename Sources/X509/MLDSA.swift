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

import SwiftASN1
import Crypto
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// An ML-DSA algorithm from RFC 9881, whose single identifier covers its keys and signatures.
@usableFromInline
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
enum MLDSAAlgorithm: Hashable, Sendable {
    case mldsa65
    case mldsa87

    @inlinable
    var algorithmIdentifier: AlgorithmIdentifier {
        switch self {
        case .mldsa65:
            return .mldsa65
        case .mldsa87:
            return .mldsa87
        }
    }

    @inlinable
    var signatureAlgorithm: Certificate.SignatureAlgorithm {
        Certificate.SignatureAlgorithm(algorithmIdentifier: self.algorithmIdentifier)
    }

    /// The name of the Swift Crypto type that implements this algorithm.
    var keyTypeName: String {
        switch self {
        case .mldsa65:
            return "MLDSA65"
        case .mldsa87:
            return "MLDSA87"
        }
    }

    private var unavailableReason: String {
        "\(self) needs macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26 or visionOS 26"
    }

    /// Parses the raw public key, throwing on OS versions without this algorithm.
    @usableFromInline
    func publicKey(rawRepresentation: some DataProtocol) throws -> any MLDSAPublicKeyImplementation {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *) else {
            throw CertificateError.unsupportedPublicKeyAlgorithm(reason: self.unavailableReason)
        }
        switch self {
        case .mldsa65:
            return try MLDSA65.PublicKey(rawRepresentation: rawRepresentation)
        case .mldsa87:
            return try MLDSA87.PublicKey(rawRepresentation: rawRepresentation)
        }
    }

    /// Parses the contents of the PKCS #8 `privateKey` octet string, throwing on OS versions without this algorithm.
    func privateKey(pkcs8PrivateKey: ArraySlice<UInt8>) throws -> any MLDSAPrivateKeyImplementation {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *) else {
            throw CertificateError.unsupportedPrivateKey(reason: self.unavailableReason)
        }
        switch self {
        case .mldsa65:
            return try MLDSA65.PrivateKey(seedRepresentation: Self.seed(pkcs8PrivateKey), publicKey: nil)
        case .mldsa87:
            return try MLDSA87.PrivateKey(seedRepresentation: Self.seed(pkcs8PrivateKey), publicKey: nil)
        }
    }

    /// The tag of RFC 9881's `seed [0] OCTET STRING` private key form.
    private static let seedIdentifier = ASN1Identifier(tagWithNumber: 0, tagClass: .contextSpecific)

    /// Reads RFC 9881's seed form, the only ML-DSA private key form supported.
    private static func seed(_ pkcs8PrivateKey: ArraySlice<UInt8>) throws -> ArraySlice<UInt8> {
        let node = try DER.parse(pkcs8PrivateKey)
        guard node.identifier == Self.seedIdentifier else {
            throw CertificateError.unsupportedPrivateKey(reason: "ML-DSA private keys must use the RFC 9881 seed form")
        }
        return try ASN1OctetString(derEncoded: node, withIdentifier: Self.seedIdentifier).bytes
    }

    /// Writes RFC 9881's seed form.
    static func pkcs8PrivateKey(seed: Data) -> [UInt8] {
        var serializer = DER.Serializer()
        try! ASN1OctetString(contentBytes: ArraySlice(seed)).serialize(
            into: &serializer,
            withIdentifier: Self.seedIdentifier
        )
        return serializer.serializedBytes
    }
}

/// Swift Crypto's ML-DSA public key API, as `BackingPublicKey` can't have a case whose payload needs macOS 26.
@usableFromInline
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
protocol MLDSAPublicKeyImplementation: Sendable {
    static var mldsaAlgorithm: MLDSAAlgorithm { get }
    var rawRepresentation: Data { get }
    func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool
}

/// Swift Crypto's ML-DSA private key API, as `BackingPrivateKey` can't have a case whose payload needs macOS 26.
@usableFromInline
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
protocol MLDSAPrivateKeyImplementation: Sendable {
    associatedtype PublicKey: MLDSAPublicKeyImplementation
    /// The contents of the PKCS #8 `privateKey` octet string.
    var pkcs8PrivateKey: [UInt8] { get }
    var publicKey: PublicKey { get }
    func signature<D: DataProtocol>(for data: D) throws -> Data
}

@available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
extension MLDSA65.PublicKey: MLDSAPublicKeyImplementation {
    @usableFromInline
    static var mldsaAlgorithm: MLDSAAlgorithm { .mldsa65 }
}

@available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
extension MLDSA65.PrivateKey: MLDSAPrivateKeyImplementation {
    @usableFromInline
    var pkcs8PrivateKey: [UInt8] { MLDSAAlgorithm.pkcs8PrivateKey(seed: self.seedRepresentation) }
}

@available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
extension MLDSA87.PublicKey: MLDSAPublicKeyImplementation {
    @usableFromInline
    static var mldsaAlgorithm: MLDSAAlgorithm { .mldsa87 }
}

@available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
extension MLDSA87.PrivateKey: MLDSAPrivateKeyImplementation {
    @usableFromInline
    var pkcs8PrivateKey: [UInt8] { MLDSAAlgorithm.pkcs8PrivateKey(seed: self.seedRepresentation) }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSAPublicKeyImplementation {
    @usableFromInline
    var mldsaAlgorithm: MLDSAAlgorithm { Self.mldsaAlgorithm }

    @usableFromInline
    func isValidSignature(
        _ signature: Certificate.Signature,
        for bytes: some DataProtocol,
        signatureAlgorithm: Certificate.SignatureAlgorithm
    ) -> Bool {
        guard case .mldsa(let rawSignature) = signature.backing else {
            return false
        }
        return self.isValidSignature(rawSignature, for: bytes, signatureAlgorithm: signatureAlgorithm)
    }

    @usableFromInline
    func isValidSignature(
        _ signature: some DataProtocol,
        for bytes: some DataProtocol,
        signatureAlgorithm: Certificate.SignatureAlgorithm
    ) -> Bool {
        signatureAlgorithm == Self.mldsaAlgorithm.signatureAlgorithm
            && self.isValidSignature(signature, for: bytes)
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension MLDSAPrivateKeyImplementation {
    @usableFromInline
    var mldsaAlgorithm: MLDSAAlgorithm { PublicKey.mldsaAlgorithm }

    @usableFromInline
    func signature(
        for bytes: some DataProtocol,
        signatureAlgorithm: Certificate.SignatureAlgorithm
    ) throws -> Certificate.Signature {
        guard signatureAlgorithm == self.mldsaAlgorithm.signatureAlgorithm else {
            throw CertificateError.unsupportedSignatureAlgorithm(
                reason: "Cannot use \(signatureAlgorithm) with \(self.mldsaAlgorithm) key"
            )
        }
        return Certificate.Signature(backing: .mldsa(try self.signature(for: bytes)))
    }

    /// The key as a PKCS #8 document.
    @usableFromInline
    var pemDocument: PEMDocument {
        let pkcs8Key = PKCS8PrivateKey(
            algorithm: self.mldsaAlgorithm.algorithmIdentifier,
            privateKey: ASN1OctetString(contentBytes: self.pkcs8PrivateKey[...])
        )
        var serializer = DER.Serializer()
        try! serializer.serialize(pkcs8Key)
        return PEMDocument(type: "PRIVATE KEY", derBytes: serializer.serializedBytes)
    }
}
