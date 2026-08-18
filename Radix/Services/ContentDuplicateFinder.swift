//
//  ContentDuplicateFinder.swift
//  Radix
//
//  Content-based duplicate analysis for the Storage Manager layer.
//

import CryptoKit
import Foundation

nonisolated enum ContentDuplicateScanPhase: String, Sendable {
    case collectingSizes
    case fingerprinting
    case hashing
    case completed
}

nonisolated struct ContentDuplicateScanProgress: Sendable {
    let phase: ContentDuplicateScanPhase
    let completed: Int
    let total: Int
    let currentPath: String?

    nonisolated var fraction: Double {
        guard total > 0 else { return phase == .completed ? 1 : 0 }
        return min(max(Double(completed) / Double(total), 0), 1)
    }
}

nonisolated struct ContentDuplicateGroup: Identifiable, Equatable, Sendable {
    let id: String
    let size: Int64
    let files: [FileNodeRecord]
    let totalFileCount: Int
    let totalAllocatedBytes: Int64
    let retainedAllocatedBytes: Int64

    nonisolated var potentialLogicalSavings: Int64 {
        size * Int64(max(totalFileCount - 1, 0))
    }

    nonisolated var potentialAllocatedSavings: Int64 {
        max(totalAllocatedBytes - retainedAllocatedBytes, 0)
    }
}

nonisolated struct ContentDuplicateScanResult: Sendable {
    let groups: [ContentDuplicateGroup]
    let candidateFileCount: Int
    let verifiedFileCount: Int
    let skippedFileCount: Int

    nonisolated var duplicateFileCount: Int {
        groups.reduce(into: 0) { total, group in
            total += max(group.totalFileCount - 1, 0)
        }
    }

    nonisolated var potentialLogicalSavings: Int64 {
        groups.reduce(into: Int64(0)) { total, group in
            total += group.potentialLogicalSavings
        }
    }
}

nonisolated enum ContentDuplicateScanEvent: Sendable {
    case progress(ContentDuplicateScanProgress)
    case completed(ContentDuplicateScanResult)
}

nonisolated struct ContentDuplicateScanOptions: Sendable {
    /// Reads are deliberately sequential and chunked so a duplicate scan does
    /// not compete with Radix's main scan for memory or file descriptors.
    var ioChunkByteCount = 1 * 1_024 * 1_024
    var sampleByteCount = 64 * 1_024
    var minimumLogicalSize: Int64 = 1
    var maximumFilesPerGroup = 500
    var maximumGroups = 10_000

    nonisolated static let `default` = ContentDuplicateScanOptions()
}

nonisolated struct ContentDuplicateFinder {
    private enum FinderError: Error {
        case fileChanged
    }

    private struct QuickFingerprintKey: Hashable, Sendable {
        let size: Int64
        let digest: Data
    }

    private struct DuplicateBucket: Sendable {
        let size: Int64
        var files: [FileNodeRecord] = []
        var totalFileCount = 0
        var totalAllocatedBytes: Int64 = 0
        var retainedAllocatedBytes: Int64 = 0

        mutating func include(
            _ file: FileNodeRecord,
            maximumFiles: Int
        ) {
            totalFileCount += 1
            totalAllocatedBytes += max(file.allocatedSize, 0)
            retainedAllocatedBytes = max(retainedAllocatedBytes, max(file.allocatedSize, 0))
            if files.count < maximumFiles {
                files.append(file)
            }
        }
    }

    /// Starts a cancellable, background duplicate scan over an already-completed
    /// Radix snapshot. The snapshot is never mutated and the detector never
    /// loads file contents into memory beyond one bounded read buffer.
    nonisolated static func scan(
        snapshot: ScanSnapshot,
        options: ContentDuplicateScanOptions = .default
    ) -> AsyncThrowingStream<ContentDuplicateScanEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task.detached(priority: .utility) {
                do {
                    let result = try Self.performScan(
                        tree: snapshot.treeStore,
                        options: options,
                        continuation: continuation
                    )
                    continuation.yield(.completed(result))
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }

            continuation.onTermination = { @Sendable _ in
                task.cancel()
            }
        }
    }

    private nonisolated static func performScan(
        tree: FileTreeStore,
        options: ContentDuplicateScanOptions,
        continuation: AsyncThrowingStream<ContentDuplicateScanEvent, Error>.Continuation
    ) throws -> ContentDuplicateScanResult {
        let safeOptions = normalized(options)
        var sizeCounts: [Int64: Int] = [:]
        var skippedFileCount = 0

        yieldProgress(
            phase: .collectingSizes,
            completed: 0,
            total: 0,
            currentPath: nil,
            to: continuation
        )

        try forEachCandidateFile(in: tree, minimumSize: safeOptions.minimumLogicalSize) { file in
            try Task.checkCancellation()
            sizeCounts[file.logicalSize, default: 0] += 1
        }

        let duplicateSizes = Set(
            sizeCounts.compactMap { size, count in
                count > 1 ? size : nil
            }
        )
        let candidateFileCount = duplicateSizes.reduce(into: 0) { total, size in
            total += sizeCounts[size, default: 0]
        }
        sizeCounts.removeAll(keepingCapacity: false)

        guard candidateFileCount > 1 else {
            yieldProgress(
                phase: .completed,
                completed: 0,
                total: 0,
                currentPath: nil,
                to: continuation
            )
            return ContentDuplicateScanResult(
                groups: [],
                candidateFileCount: candidateFileCount,
                verifiedFileCount: 0,
                skippedFileCount: 0
            )
        }

        var quickCounts: [QuickFingerprintKey: Int] = [:]
        var fingerprintedFileCount = 0
        try forEachCandidateFile(in: tree, minimumSize: safeOptions.minimumLogicalSize) { tryFile in
            guard duplicateSizes.contains(tryFile.logicalSize) else { return }
            try Task.checkCancellation()
            do {
                let key = try quickFingerprint(
                    for: tryFile,
                    sampleByteCount: safeOptions.sampleByteCount
                )
                quickCounts[key, default: 0] += 1
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                skippedFileCount += 1
            }
            fingerprintedFileCount += 1
            if fingerprintedFileCount.isMultiple(of: 128) || fingerprintedFileCount == candidateFileCount {
                yieldProgress(
                    phase: .fingerprinting,
                    completed: fingerprintedFileCount,
                    total: candidateFileCount,
                    currentPath: tryFile.url.path,
                    to: continuation
                )
            }
        }
        quickCounts = quickCounts.filter { $0.value > 1 }

        var buckets: [Data: DuplicateBucket] = [:]
        var verifiedFileCount = 0
        var hashedFileCount = 0
        try forEachCandidateFile(in: tree, minimumSize: safeOptions.minimumLogicalSize) { tryFile in
            guard duplicateSizes.contains(tryFile.logicalSize) else { return }
            try Task.checkCancellation()
            do {
                let quickKey = try quickFingerprint(
                    for: tryFile,
                    sampleByteCount: safeOptions.sampleByteCount
                )
                if quickCounts[quickKey, default: 0] > 1 {
                    let digest = try fullFingerprint(
                        for: tryFile,
                        chunkByteCount: safeOptions.ioChunkByteCount
                    )
                    verifiedFileCount += 1
                    var bucket = buckets[digest] ?? DuplicateBucket(
                        size: tryFile.logicalSize
                    )
                    bucket.include(
                        tryFile,
                        maximumFiles: safeOptions.maximumFilesPerGroup
                    )
                    buckets[digest] = bucket
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                skippedFileCount += 1
            }

            hashedFileCount += 1
            if hashedFileCount.isMultiple(of: 128) || hashedFileCount == candidateFileCount {
                yieldProgress(
                    phase: .hashing,
                    completed: hashedFileCount,
                    total: candidateFileCount,
                    currentPath: tryFile.url.path,
                    to: continuation
                )
            }
        }

        let groups = buckets
            .filter { $0.value.totalFileCount > 1 }
            .map { digest, bucket in
                ContentDuplicateGroup(
                    id: digest.hexString,
                    size: bucket.size,
                    files: bucket.files.sorted { $0.url.path < $1.url.path },
                    totalFileCount: bucket.totalFileCount,
                    totalAllocatedBytes: bucket.totalAllocatedBytes,
                    retainedAllocatedBytes: bucket.retainedAllocatedBytes
                )
            }
            .sorted {
                if $0.potentialLogicalSavings != $1.potentialLogicalSavings {
                    return $0.potentialLogicalSavings > $1.potentialLogicalSavings
                }
                if $0.size != $1.size {
                    return $0.size > $1.size
                }
                return $0.id < $1.id
            }

        yieldProgress(
            phase: .completed,
            completed: candidateFileCount,
            total: candidateFileCount,
            currentPath: nil,
            to: continuation
        )

        return ContentDuplicateScanResult(
            groups: Array(groups.prefix(safeOptions.maximumGroups)),
            candidateFileCount: candidateFileCount,
            verifiedFileCount: verifiedFileCount,
            skippedFileCount: skippedFileCount
        )
    }

    private nonisolated static func normalized(
        _ options: ContentDuplicateScanOptions
    ) -> ContentDuplicateScanOptions {
        var result = options
        result.ioChunkByteCount = max(result.ioChunkByteCount, 4 * 1_024)
        result.sampleByteCount = max(result.sampleByteCount, 4 * 1_024)
        result.minimumLogicalSize = max(result.minimumLogicalSize, 1)
        result.maximumFilesPerGroup = max(result.maximumFilesPerGroup, 2)
        result.maximumGroups = max(result.maximumGroups, 1)
        return result
    }

    private nonisolated static func forEachCandidateFile(
        in tree: FileTreeStore,
        minimumSize: Int64,
        _ body: (FileNodeRecord) throws -> Void
    ) throws {
        try tree.forEachIndexedNodeID(excludingRoot: true) { nodeID in
            guard let file = tree.node(id: nodeID), isCandidate(file, minimumSize: minimumSize) else {
                return
            }
            try body(file)
        }
    }

    private nonisolated static func isCandidate(
        _ file: FileNodeRecord,
        minimumSize: Int64
    ) -> Bool {
        !file.isDirectory
            && !file.isSymbolicLink
            && !file.isSynthetic
            && !file.isAutoSummarized
            && file.isAccessible
            && file.logicalSize >= minimumSize
    }

    private nonisolated static func quickFingerprint(
        for file: FileNodeRecord,
        sampleByteCount: Int
    ) throws -> QuickFingerprintKey {
        let handle = try FileHandle(forReadingFrom: file.url)
        defer { try? handle.close() }

        let size = file.logicalSize
        let sampleSize = Int64(sampleByteCount)
        var sample = Data()
        if size <= sampleSize * 2 {
            sample = try read(
                from: handle,
                byteCount: Int(clamping: size)
            )
            guard sample.count == Int(clamping: size) else {
                throw FinderError.fileChanged
            }
        } else {
            let firstSample = try read(from: handle, byteCount: sampleByteCount)
            guard firstSample.count == sampleByteCount else {
                throw FinderError.fileChanged
            }
            sample.append(firstSample)
            handle.seek(toFileOffset: UInt64(size - sampleSize))
            let lastSample = try read(from: handle, byteCount: sampleByteCount)
            guard lastSample.count == sampleByteCount else {
                throw FinderError.fileChanged
            }
            sample.append(lastSample)
        }

        var hasher = SHA256()
        hasher.update(data: sample)
        return QuickFingerprintKey(size: size, digest: Data(hasher.finalize()))
    }

    private nonisolated static func fullFingerprint(
        for file: FileNodeRecord,
        chunkByteCount: Int
    ) throws -> Data {
        let handle = try FileHandle(forReadingFrom: file.url)
        defer { try? handle.close() }

        var hasher = SHA256()
        var bytesRead: Int64 = 0
        while true {
            try Task.checkCancellation()
            guard let chunk = try handle.read(upToCount: chunkByteCount), !chunk.isEmpty else {
                break
            }
            hasher.update(data: chunk)
            bytesRead += Int64(chunk.count)
        }
        guard bytesRead == file.logicalSize else {
            throw FinderError.fileChanged
        }
        return Data(hasher.finalize())
    }

    private nonisolated static func read(
        from handle: FileHandle,
        byteCount: Int
    ) throws -> Data {
        guard byteCount > 0 else { return Data() }
        var result = Data()
        result.reserveCapacity(byteCount)
        while result.count < byteCount {
            try Task.checkCancellation()
            guard let chunk = try handle.read(upToCount: byteCount - result.count), !chunk.isEmpty else {
                break
            }
            result.append(chunk)
        }
        return result
    }

    private nonisolated static func yieldProgress(
        phase: ContentDuplicateScanPhase,
        completed: Int,
        total: Int,
        currentPath: String?,
        to continuation: AsyncThrowingStream<ContentDuplicateScanEvent, Error>.Continuation
    ) {
        continuation.yield(.progress(ContentDuplicateScanProgress(
            phase: phase,
            completed: completed,
            total: total,
            currentPath: currentPath
        )))
    }
}

private extension Data {
    nonisolated var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
