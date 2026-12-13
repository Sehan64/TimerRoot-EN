package com.kpgc.timerroot.ota

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.Locale
import java.util.function.Consumer
import kotlin.math.min
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream

/**
 * 从 OTA 链接里只把 boot 分区拉下来，产出可以直接喂给 [Deriver] 的 boot.img。
 *
 * 支持两种链接：
 *   - 直接指向 payload.bin（AB OTA 里那个文件）
 *   - 指向完整 OTA zip（payload.bin 以 Stored 方式放在里面）
 *
 * 全程只用 HTTP Range：先把 24 字节 header 和 manifest 读下来，算出 boot 在
 * data blob 里的偏移，然后只下载 boot 的那几个 block（通常几十 MB），
 * 不会整包下载几个 GB。
 *
 * 移植自 GhostLock 的 OtaPayloadExtractor，做了三处简化：
 *   - 去掉了协程（调用方本来就在后台线程，阻塞即可）
 *   - 只取 boot，不再顺带 xbl_config（推导只需要内核）
 *   - REPLACE_BZ 用 commons-compress 解（app/libs 里那个 jar，1.1 MB）
 */
object OtaBoot {

    private const val END_BYTES_SIZE = 65536
    private const val LOCAL_HEADER_PROBE_SIZE = 256
    /** update_engine 把数据切成 2 MB 左右的 op，超过这个数说明解析错了。 */
    private const val MAX_OP_BYTES = 64L * 1024 * 1024

    /**
     * @return 成功返回 ""，失败返回 "ERR: 原因"
     */
    @JvmStatic
    fun fetchBoot(url: String, outFile: File, log: Consumer<String>): String {
        return try {
            val reader = HttpRangeReader()
            val fileLength = reader.fileLength(url)
                ?: return "ERR: " + (reader.lastError
                    ?: "Cannot reach the target, or the server does not support Range (cannot get file length)")
            if (fileLength <= 0) {
                return "ERR: remote file length is 0"
            }
            log.accept("Remote file " + formatSize(fileLength) + ", locating payload…")

            val payloadStart = locatePayloadStart(reader, url, fileLength, log)
            val headerBytes = reader.read(url, payloadStart, PayloadBinUtils.HEADER_SIZE)
                ?: return "ERR: cannot read payload header"
            val header = PayloadBinUtils.parseHeader(headerBytes)
                ?: return "ERR: invalid payload header (no CrAU magic)"

            val manifestBytes = reader.read(
                url, payloadStart + PayloadBinUtils.HEADER_SIZE, header.manifestSize.toInt()
            ) ?: return "ERR: cannot read payload manifest"

            val partitions = PayloadBinUtils.listPartitions(manifestBytes)
            if ("boot" !in partitions) {
                return "ERR: this payload has no boot partition (found: ${partitions.joinToString()})"
            }
            val ops = PayloadBinUtils.partitionOperations(manifestBytes, "boot")
            if (ops.isEmpty()) {
                return "ERR: the payload has no operations for the boot partition"
            }

            val blockSize = PayloadBinUtils.blockSize(manifestBytes)
            val dataBase = payloadStart + PayloadBinUtils.HEADER_SIZE +
                    header.manifestSize + header.signatureSize
            val totalBytes = ops.sumOf { it.dataLength }
            log.accept(
                "boot: " + ops.size + " ops / " + formatSize(totalBytes) +
                        ", blockSize=" + blockSize
            )

            val maxEnd = ops.flatMap { it.destExtents }
                .maxOfOrNull { (it.startBlock + it.numBlocks) * blockSize }
                ?: return "ERR: boot partition length is 0"

            var done = 0L
            var lastLog = 0L
            if (outFile.exists() && !outFile.delete()) {
                return "ERR: cannot delete old file " + outFile.absolutePath
            }

            RandomAccessFile(outFile, "rw").use { raf ->
                raf.setLength(maxEnd)
                for (op in ops) {
                    when (op.type) {
                        PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD -> {
                            // setLength 已经把这块填 0
                        }

                        PayloadBinUtils.OP_REPLACE -> {
                            if (op.dataLength > MAX_OP_BYTES) {
                                return "ERR: invalid REPLACE op length (" + op.dataLength + "); likely a parse misalignment"
                            }
                            val data = reader.read(
                                url, dataBase + op.dataOffset, op.dataLength.toInt()
                            ) ?: return "ERR: failed to download REPLACE data"
                            writeExtents(raf, data, op.destExtents, blockSize)
                        }

                        PayloadBinUtils.OP_REPLACE_XZ -> {
                            if (op.dataLength > MAX_OP_BYTES) {
                                return "ERR: invalid XZ op length (" + op.dataLength + "); likely a parse misalignment"
                            }
                            val compressed = reader.read(
                                url, dataBase + op.dataOffset, op.dataLength.toInt()
                            ) ?: return "ERR: failed to download XZ data"
                            val rawSize = op.destExtents.sumOf { it.numBlocks } * blockSize
                            val plain = XzDecoder.decode(compressed, rawSize.toInt())
                            writeExtents(raf, plain, op.destExtents, blockSize)
                        }

                        PayloadBinUtils.OP_REPLACE_BZ -> {
                            if (op.dataLength > MAX_OP_BYTES) {
                                return "ERR: invalid BZ op length (" + op.dataLength + "); likely a parse misalignment"
                            }
                            val compressed = reader.read(
                                url, dataBase + op.dataOffset, op.dataLength.toInt()
                            ) ?: return "ERR: failed to download BZ data"
                            val plain = BZip2CompressorInputStream(
                                ByteArrayInputStream(compressed)
                            ).use { it.readBytes() }
                            writeExtents(raf, plain, op.destExtents, blockSize)
                        }

                        else -> return "ERR: unsupported payload operation type " + op.type
                    }
                    done += op.dataLength
                    val now = System.currentTimeMillis()
                    if (now - lastLog >= 2000) {
                        lastLog = now
                        val pct = if (totalBytes > 0) done * 100.0 / totalBytes else 0.0
                        log.accept(
                            "Downloading " + formatSize(done) + " / " + formatSize(totalBytes) +
                                    " (" + String.format(Locale.US, "%.0f", pct) + "%)"
                        )
                    }
                }
            }
            if (!outFile.isFile || outFile.length() == 0L) {
                return "ERR: output file is empty after writing"
            }
            log.accept("boot.img ready: " + formatSize(outFile.length()))
            ""
        } catch (e: Throwable) {
            "ERR: " + (e.message ?: e.toString())
        }
    }

    private fun locatePayloadStart(
        reader: HttpRangeReader, url: String, fileLength: Long, log: Consumer<String>
    ): Long {
        // 1) 直接就是 payload.bin？
        val head = reader.read(url, 0L, 4)
        if (head != null && head.size >= 4 &&
            head.contentEquals(PayloadBinUtils.PAYLOAD_MAGIC)
        ) {
            log.accept("Detected a direct payload.bin link")
            return 0L
        }

        // 2) 当成 zip，从尾部找中央目录
        val tailSize = min(fileLength, END_BYTES_SIZE.toLong()).toInt()
        val tail = reader.read(url, fileLength - tailSize, tailSize)
            ?: throw IOException("Cannot read end of file (zip central directory)" +
                (reader.lastError?.let { "— $it" } ?: ""))

        val cd = ZipFileUtils.locateCentralDirectory(tail, fileLength)
        if (cd.offset < 0 || cd.size <= 0 || cd.offset + cd.size > fileLength) {
            throw IOException("This link is neither payload.bin nor an OTA zip")
        }
        val cdBytes = reader.read(url, cd.offset, cd.size.toInt())
            ?: throw IOException("Cannot read zip central directory" +
                (reader.lastError?.let { "— $it" } ?: ""))

        val entry = ZipFileUtils.locateEntries(cdBytes, setOf(PayloadBinUtils.PAYLOAD_ENTRY))[
                PayloadBinUtils.PAYLOAD_ENTRY
        ] ?: throw IOException("zip does not contain " + PayloadBinUtils.PAYLOAD_ENTRY)

        if (entry.method != 0) {
            throw IOException(
                "payload.bin inside the zip is compressed (method=" + entry.method +
                        "); only Stored is supported"
            )
        }
        val headerOffset = entry.localHeaderOffset
        if (headerOffset !in 0..<fileLength) {
            throw IOException("zip local header offset out of bounds")
        }
        val probeSize = min(fileLength - headerOffset, LOCAL_HEADER_PROBE_SIZE.toLong()).toInt()
        val localHeader = reader.read(url, headerOffset, probeSize)
            ?: throw IOException("Cannot read payload.bin local header")
        val innerOffset = ZipFileUtils.locateLocalFileOffset(localHeader)
        if (innerOffset !in 0..probeSize.toLong()) {
            throw IOException("Failed to parse payload.bin local header")
        }
        val payloadStart = headerOffset + innerOffset
        log.accept(
            "Located payload.bin in the OTA zip at offset " + payloadStart +
                    " (" + formatSize(entry.uncompressedSize) + ")"
        )
        return payloadStart
    }

    private fun writeExtents(
        raf: RandomAccessFile, data: ByteArray, extents: List<PayloadBinUtils.Extent>,
        blockSize: Long
    ) {
        var pos = 0
        for (ext in extents) {
            val len = (ext.numBlocks * blockSize).toInt()
            if (len <= 0) {
                continue
            }
            if (pos + len > data.size) {
                throw IOException("Decompressed data does not fill the extent (need " + (pos + len) + ", got " + data.size + ")")
            }
            raf.seek(ext.startBlock * blockSize)
            raf.write(data, pos, len)
            pos += len
        }
    }

    private fun formatSize(bytes: Long): String {
        if (bytes < 1024) {
            return "$bytes B"
        }
        val kb = bytes / 1024.0
        if (kb < 1024) {
            return String.format(Locale.US, "%.0f KB", kb)
        }
        val mb = kb / 1024.0
        if (mb < 1024) {
            return String.format(Locale.US, "%.1f MB", mb)
        }
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }
}
