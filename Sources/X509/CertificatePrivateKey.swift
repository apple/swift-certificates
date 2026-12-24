//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCertificates open source project
//
// Copyright (c) 2022 Apple Inc. and the SwiftCertificates project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCertificates project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import SwiftASN1
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
@preconcurrency import Crypto
import CryptoExtras

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate {
    /// A private key for use with a certificate.
    ///
    /// This type is an opaque wrapper around the various private key types
    /// provided by `swift-crypto` and `Security`. Construct this key from
    /// one of those types.
    ///
    /// As private keys are never sent over the wire, this type does not support
    /// unwrapping back into the underlying key types.
    public struct PrivateKey {
        @usableFromInline
        var backing: BackingPrivateKey

        @inlinable
        internal init(backing: BackingPrivateKey) {
            self.backing = backing
        }

        /// Construct a private key wrapping a P256 private key.
        /// - Parameter p256: The P256 private key to wrap.
        @inlinable
        public init(_ p256: P256.Signing.PrivateKey) {
            self.backing = .p256(p256)
        }

        /// Construct a private key wrapping a P384 private key.
        /// - Parameter p384: The P384 private key to wrap.
        @inlinable
        public init(_ p384: P384.Signing.PrivateKey) {
            self.backing = .p384(p384)
        }

        /// Construct a private key wrapping a P521 private key.
        /// - Parameter p521: The P521 private key to wrap.
        @inlinable
        public init(_ p521: P521.Signing.PrivateKey) {
            self.backing = .p521(p521)
        }

        /// Construct a private key wrapping a RSA private key.
        /// - Parameter rsa: The RSA private key to wrap.
        @inlinable
        public init(_ rsa: _RSA.Signing.PrivateKey) {
            self.backing = .rsa(rsa)
        }

        /// Construct a private key wrapping an Ed25519 private key.
        /// - Parameter ed25519: The Ed25519 private key to wrap.
        @inlinable
        public init(_ ed25519: Curve25519.Signing.PrivateKey) {
            self.backing = .ed25519(ed25519)
        }

        /// Construct a private key wrapping an ML-DSA-65 private key.
        /// - Parameter mldsa65: The ML-DSA-65 private key to wrap.
        @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
        @inlinable
        public init(_ mldsa65: MLDSA65.PrivateKey) {
            self.backing = .mldsa(mldsa65)
        }

        /// Construct a private key wrapping an ML-DSA-87 private key.
        /// - Parameter mldsa87: The ML-DSA-87 private key to wrap.
        @available(macOS 26, iOS 26, watchOS 26, tvOS 26, macCatalyst 26, visionOS 26, *)
        @inlinable
        public init(_ mldsa87: MLDSA87.PrivateKey) {
            self.backing = .mldsa(mldsa87)
        }

        #if canImport(Security)
        /// Construct a private key wrapping a SecureEnclave.P256 private key.
        /// - Parameter secureEnclaveP256: The SecureEnclave.P256 private key to wrap.
        @inlinable
        public init(_ secureEnclaveP256: SecureEnclave.P256.Signing.PrivateKey) {
            self.backing = .secureEnclaveP256(secureEnclaveP256)
        }

        /// Construct a private key wrapping a SecKey private key.
        /// - Parameter secKey: The SecKey private key to wrap.
        @inlinable
        public init(_ secKey: SecKey) throws {
            self.backing = .secKey(try SecKeyWrapper(key: secKey))
        }
        #endif

        /// Construct a private key wrapping a custom private key.
        /// - Parameter custom: The custom private key to wrap.
        @inlinable
        public init(_ custom: some CustomPrivateKey) {
            self.backing = .custom(custom)
        }

        /// Use the private key to sign the provided bytes with a given signature algorithm.
        ///
        /// - Parameters:
        ///   - bytes: The data to create the signature for.
        ///   - signatureAlgorithm: The signature algorithm to use.
        /// - Returns: The signature.
        @inlinable
        public func sign<Bytes: DataProtocol>(
            bytes: Bytes,
            signatureAlgorithm: SignatureAlgorithm
        ) throws -> Signature {
            switch self.backing {
            case .p256(let p256):
                return try p256.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .p384(let p384):
                return try p384.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .p521(let p521):
                return try p521.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .rsa(let rsa):
                return try rsa.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            #if canImport(Security)
            case .secureEnclaveP256(let secureEnclaveP256):
                return try secureEnclaveP256.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .secKey(let secKeyWrapper):
                return try secKeyWrapper.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            #endif
            case .ed25519(let ed25519):
                return try ed25519.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .mldsa(let mldsa):
                return try mldsa.signature(for: bytes, signatureAlgorithm: signatureAlgorithm)
            case .custom(let custom):
                return try custom.signSynchronously(bytes: bytes, signatureAlgorithm: signatureAlgorithm)
            }
        }

        /// Use the private key to sign the provided bytes asynchronously with a given signature algorithm.
        ///
        /// - Parameters:
        ///   - bytes: The data to create the signature for.
        ///   - signatureAlgorithm: The signature algorithm to use.
        /// - Returns: The signature.
        @inlinable
        public func signAsynchronously<Bytes: DataProtocol & Sendable>(
            bytes: Bytes,
            signatureAlgorithm: SignatureAlgorithm
        ) async throws -> Signature {
            switch self.backing {
            case .custom(let custom):
                return try await custom.signAsynchronously(bytes: bytes, signatureAlgorithm: signatureAlgorithm)
            default:
                return try self.sign(bytes: bytes, signatureAlgorithm: signatureAlgorithm)
            }
        }

        /// Obtain the ``Certificate/PublicKey-swift.struct`` corresponding to
        /// this private key.
        @inlinable
        public var publicKey: PublicKey {
            switch self.backing {
            case .p256(let p256):
                return PublicKey(p256.publicKey)
            case .p384(let p384):
                return PublicKey(p384.publicKey)
            case .p521(let p521):
                return PublicKey(p521.publicKey)
            case .rsa(let rsa):
                return PublicKey(rsa.publicKey)
            #if canImport(Security)
            case .secureEnclaveP256(let secureEnclaveP256):
                return PublicKey(secureEnclaveP256.publicKey)
            case .secKey(let secKeyWrapper):
                return secKeyWrapper.publicKey
            #endif
            case .ed25519(let ed25519):
                return PublicKey(ed25519.publicKey)
            case .mldsa(let mldsa):
                return PublicKey(backing: .mldsa(mldsa.publicKey))
            case .custom(let custom):
                return custom.publicKey
            }
        }

        @inlinable
        var defaultSignatureAlgorithm: SignatureAlgorithm {
            switch backing {
            case .p256:
                return .ecdsaWithSHA256
            case .p384:
                return .ecdsaWithSHA384
            case .p521:
                return .ecdsaWithSHA512
            case .rsa:
                return .sha256WithRSAEncryption
            #if canImport(Security)
            case .secureEnclaveP256:
                return .ecdsaWithSHA256
            case .secKey(let key):
                switch key.type {
                case .RSA:
                    return .sha256WithRSAEncryption
                case .ECDSA(let keySize):
                    switch keySize {
                    case .P256:
                        return .ecdsaWithSHA256
                    case .P384:
                        return .ecdsaWithSHA384
                    case .P521:
                        return .ecdsaWithSHA512
                    }
                }
            #endif
            case .ed25519:
                return .ed25519
            case .mldsa(let mldsa):
                return mldsa.mldsaAlgorithm.signatureAlgorithm
            case .custom(let custom):
                return custom.defaultSignatureAlgorithm
            }
        }
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate.PrivateKey: Hashable {}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate.PrivateKey: Sendable {}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate.PrivateKey: CustomStringConvertible {
    public var description: String {
        switch self.backing {
        case .p256:
            return "P256.PrivateKey"
        case .p384:
            return "P384.PrivateKey"
        case .p521:
            return "P521.PrivateKey"
        case .rsa(let publicKey):
            return "RSA\(publicKey.keySizeInBits).PrivateKey"
        #if canImport(Security)
        case .secureEnclaveP256:
            return "SecureEnclave.P256.PrivateKey"
        case .secKey:
            return "SecKey"
        #endif
        case .ed25519:
            return "Ed25519.PrivateKey"
        case .mldsa(let mldsa):
            return "\(mldsa.mldsaAlgorithm.keyTypeName).PrivateKey"
        case .custom(let custom):
            if let custom = custom as? CustomStringConvertible {
                return custom.description
            }
            return "CustomPrivateKey"
        }
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate.PrivateKey {
    @usableFromInline
    enum BackingPrivateKey: Hashable, Sendable {
        case p256(Crypto.P256.Signing.PrivateKey)
        case p384(Crypto.P384.Signing.PrivateKey)
        case p521(Crypto.P521.Signing.PrivateKey)
        case rsa(CryptoExtras._RSA.Signing.PrivateKey)
        #if canImport(Security)
        case secureEnclaveP256(SecureEnclave.P256.Signing.PrivateKey)
        case secKey(SecKeyWrapper)
        #endif
        case ed25519(Crypto.Curve25519.Signing.PrivateKey)
        case mldsa(any MLDSAPrivateKeyImplementation)
        case custom(any CustomPrivateKey)

        @inlinable
        static func == (lhs: BackingPrivateKey, rhs: BackingPrivateKey) -> Bool {
            switch (lhs, rhs) {
            case (.p256(let l), .p256(let r)):
                return l.rawRepresentation == r.rawRepresentation
            case (.p384(let l), .p384(let r)):
                return l.rawRepresentation == r.rawRepresentation
            case (.p521(let l), .p521(let r)):
                return l.rawRepresentation == r.rawRepresentation
            case (.rsa(let l), .rsa(let r)):
                return l.derRepresentation == r.derRepresentation
            #if canImport(Security)
            case (.secureEnclaveP256(let l), .secureEnclaveP256(let r)):
                return l.dataRepresentation == r.dataRepresentation
            case (.secKey(let l), .secKey(let r)):
                return l.publicKey.backing == r.publicKey.backing
            #endif
            case (.ed25519(let l), .ed25519(let r)):
                return l.rawRepresentation == r.rawRepresentation
            case (.mldsa(let l), .mldsa(let r)):
                return l.mldsaAlgorithm == r.mldsaAlgorithm
                    && l.pkcs8PrivateKey == r.pkcs8PrivateKey
            case (.custom(let l), .custom(let r)):
                return l.publicKey == r.publicKey
            default:
                return false
            }
        }

        @inlinable
        func hash(into hasher: inout Hasher) {
            switch self {
            case .p256(let digest):
                hasher.combine(0)
                hasher.combine(digest.rawRepresentation)
            case .p384(let digest):
                hasher.combine(1)
                hasher.combine(digest.rawRepresentation)
            case .p521(let digest):
                hasher.combine(2)
                hasher.combine(digest.rawRepresentation)
            case .rsa(let digest):
                hasher.combine(3)
                hasher.combine(digest.derRepresentation)
            #if canImport(Security)
            case .secureEnclaveP256(let digest):
                hasher.combine(4)
                hasher.combine(digest.dataRepresentation)
            case .secKey(let secKeyWrapper):
                hasher.combine(5)
                hasher.combine(secKeyWrapper.privateKey.hashValue)
                hasher.combine(secKeyWrapper.publicKey.hashValue)
            #endif
            case .ed25519(let digest):
                hasher.combine(6)
                hasher.combine(digest.rawRepresentation)
            case .mldsa(let mldsa):
                hasher.combine(7)
                hasher.combine(mldsa.mldsaAlgorithm)
                hasher.combine(mldsa.pkcs8PrivateKey)
            case .custom(let key):
                hasher.combine(key)
            }
        }
    }
}

@available(macOS 11.0, iOS 14, tvOS 14, watchOS 7, macCatalyst 14, visionOS 1.0, *)
extension Certificate.PrivateKey {
    @inlinable
    static var pemDiscriminatorForRSA: String { "RSA PRIVATE KEY" }

    @inlinable
    static var pemDiscriminatorForSEC1: String { "EC PRIVATE KEY" }

    @inlinable
    static var pemDiscriminatorForPKCS8: String { "PRIVATE KEY" }

    @inlinable
    public init(pemEncoded: String) throws {
        try self.init(pemDocument: PEMDocument(pemString: pemEncoded))
    }

    @inlinable
    public init(pemDocument: PEMDocument) throws {
        switch pemDocument.discriminator {
        case Self.pemDiscriminatorForRSA:
            self = try .init(CryptoExtras._RSA.Signing.PrivateKey.init(derRepresentation: pemDocument.derBytes))

        case Self.pemDiscriminatorForSEC1:
            let sec1 = try SEC1PrivateKey(derEncoded: pemDocument.derBytes)
            self = try .init(ecdsaAlgorithm: sec1.algorithm, rawEncodedPrivateKey: sec1.privateKey.bytes)

        case Self.pemDiscriminatorForPKCS8:
            self = try .init(derBytes: pemDocument.derBytes)

        default:
            throw ASN1Error.invalidPEMDocument(
                reason:
                    "PEMDocument has incorrect discriminator \(pemDocument.discriminator). Expected \(Self.pemDiscriminatorForPKCS8), \(Self.pemDiscriminatorForSEC1) or \(Self.pemDiscriminatorForRSA) instead"
            )
        }
    }

    @inlinable
    init(ecdsaAlgorithm: AlgorithmIdentifier?, rawEncodedPrivateKey: ArraySlice<UInt8>) throws {
        switch ecdsaAlgorithm {
        case .some(.ecdsaP256):
            self = try .init(P256.Signing.PrivateKey(rawRepresentation: rawEncodedPrivateKey))
        case .some(.ecdsaP384):
            self = try .init(P384.Signing.PrivateKey(rawRepresentation: rawEncodedPrivateKey))
        case .some(.ecdsaP521):
            self = try .init(P521.Signing.PrivateKey(rawRepresentation: rawEncodedPrivateKey))
        default:
            throw CertificateError.unsupportedPrivateKey(
                reason: "unknown algorithm \(String(reflecting: ecdsaAlgorithm))"
            )
        }
    }

    @inlinable
    public func serializeAsPEM() throws -> PEMDocument {
        switch backing {
        case .p256(let key): return try PEMDocument(pemString: key.pemRepresentation)
        case .p384(let key): return try PEMDocument(pemString: key.pemRepresentation)
        case .p521(let key): return try PEMDocument(pemString: key.pemRepresentation)
        case .rsa(let key): return try PEMDocument(pemString: key.pemRepresentation)
        #if canImport(Security)
        case .secureEnclaveP256:
            throw CertificateError.unsupportedPrivateKey(
                reason: "secure enclave private keys can not be serialised as PEM"
            )
        case .secKey(let key): return try key.pemDocument()
        #endif
        case .ed25519(let key): return key.pemRepresentation
        case .mldsa(let key): return key.pemDocument
        case .custom(let key): return try key.serializeAsPEM()
        }
    }
}

@available(macOS 11.0, iOS 14, tvOS 14, watchOS 7, macCatalyst 14, visionOS 1.0, *)
extension Certificate.PrivateKey {
    /// Initialize a new certificate private key from PKCS8-format DER bytes.
    public init(derBytes: [UInt8]) throws {
        let pkcs8 = try PKCS8PrivateKey(derEncoded: derBytes)
        switch pkcs8.algorithm {
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            let sec1 = try SEC1PrivateKey(derEncoded: pkcs8.privateKey.bytes)
            if let innerAlgorithm = sec1.algorithm, innerAlgorithm != pkcs8.algorithm {
                throw ASN1Error.invalidASN1Object(
                    reason: "algorithm mismatch. PKCS#8 is \(pkcs8.algorithm) but inner SEC1 is \(innerAlgorithm)"
                )
            }
            self = try .init(ecdsaAlgorithm: pkcs8.algorithm, rawEncodedPrivateKey: sec1.privateKey.bytes)

        case .rsaKey:
            self = try .init(CryptoExtras._RSA.Signing.PrivateKey(derRepresentation: pkcs8.privateKey.bytes))
        case .ed25519:
            self = try .init(Curve25519.Signing.PrivateKey(pkcs8Key: pkcs8))
        case .mldsa65:
            let key = try MLDSAAlgorithm.mldsa65.privateKey(pkcs8PrivateKey: pkcs8.privateKey.bytes)
            self = .init(backing: .mldsa(key))
        case .mldsa87:
            let key = try MLDSAAlgorithm.mldsa87.privateKey(pkcs8PrivateKey: pkcs8.privateKey.bytes)
            self = .init(backing: .mldsa(key))
        default:
            throw CertificateError.unsupportedPrivateKey(reason: "unknown algorithm \(pkcs8.algorithm)")
        }
    }
}

@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Certificate.PrivateKey {
    /// Return a list of all supported signature types for this private key. The ordering is not a comment on the
    /// preference or security of the contained algorithms.
    @inlinable
    public var supportedSignatureAlgorithms: [Certificate.SignatureAlgorithm] {
        switch backing {
        case .p256, .p384, .p521:
            return [.ecdsaWithSHA512, .ecdsaWithSHA384, .ecdsaWithSHA256]
        case .rsa:
            return [
                .sha512WithRSAEncryption, .sha384WithRSAEncryption, .sha256WithRSAEncryption, .sha1WithRSAEncryption,
            ]
        #if canImport(Security)
        case .secureEnclaveP256:
            return [.ecdsaWithSHA512, .ecdsaWithSHA384, .ecdsaWithSHA256]
        case .secKey(let key):
            switch key.type {
            case .RSA:
                return [
                    .sha512WithRSAEncryption, .sha384WithRSAEncryption, .sha256WithRSAEncryption,
                    .sha1WithRSAEncryption,
                ]
            case .ECDSA:
                return [.ecdsaWithSHA512, .ecdsaWithSHA384, .ecdsaWithSHA256]
            }
        #endif
        case .ed25519:
            return [.ed25519]
        case .mldsa(let mldsa):
            return [mldsa.mldsaAlgorithm.signatureAlgorithm]
        case .custom(let customKey):
            return customKey.supportedSignatureAlgorithms
        }
    }
}

#if canImport(Darwin)
@available(macOS 10.15, iOS 13, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension SecKey {
    /// Creates an instance of ``Security/SecKey`` from ``Certificate/PrivateKey``.
    ///
    /// To create an instance of ``Certificate/PrivateKey``, use ``Certificate/PrivateKey/init(_:)-(SecKey)`` instead.
    ///
    /// P256, P384, P521, and RSA software keys are imported into a new `SecKey`. A private key that was
    /// constructed from a `SecKey` returns that same `SecKey`.
    ///
    /// Ed25519 keys, `SecureEnclave.P256.Signing.PrivateKey` keys, and ``CustomPrivateKey`` keys cannot be
    /// represented as a `SecKey`, and cause this function to throw. To use a Secure Enclave key with
    /// `Security`, create it as a `SecKey` and wrap it with ``Certificate/PrivateKey/init(_:)-(SecKey)``.
    ///
    /// - Parameter privateKey: The `Certificate.PrivateKey` instance used to initialize this new `SecKey` instance
    /// - Returns: A new `SecKey` instance based on the provided `Certificate.PrivateKey` instance
    public static func makeWithPrivateKey(_ privateKey: Certificate.PrivateKey) throws -> SecKey {
        let keyType: CFString
        let keyData: Data
        switch privateKey.backing {
        case .p256(let key):
            keyType = kSecAttrKeyTypeECSECPrimeRandom
            keyData = key.x963Representation
        case .p384(let key):
            keyType = kSecAttrKeyTypeECSECPrimeRandom
            keyData = key.x963Representation
        case .p521(let key):
            keyType = kSecAttrKeyTypeECSECPrimeRandom
            keyData = key.x963Representation
        case .rsa(let key):
            keyType = kSecAttrKeyTypeRSA
            // PKCS #1 RSAPrivateKey, the format `SecKeyCreateWithData` expects for RSA.
            keyData = key.derRepresentation
        case .secKey(let wrapper):
            return wrapper.privateKey
        case .secureEnclaveP256:
            // The key's data representation is an opaque Secure Enclave blob, and Security offers no
            // public way to rebuild a `SecKey` around one.
            throw CertificateError.unsupportedPrivateKey(
                reason: "SecureEnclave.P256 private keys cannot be converted to SecKey"
            )
        case .ed25519:
            throw CertificateError.unsupportedPrivateKey(reason: "SecKey does not support Ed25519 private keys")
        case .custom:
            throw CertificateError.unsupportedPrivateKey(reason: "custom private keys cannot be converted to SecKey")
        }

        let attributes: [CFString: Any] = [
            kSecAttrKeyType: keyType,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyData as CFData, attributes as CFDictionary, &error) else {
            if let error = error?.takeRetainedValue() {
                throw CertificateError.unsupportedPrivateKey(reason: "cannot create SecKey: \(error)")
            }
            throw CertificateError.unsupportedPrivateKey(reason: "SecKeyCreateWithData returned no key")
        }
        return secKey
    }
}
#endif
