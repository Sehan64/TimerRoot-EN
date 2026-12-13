package com.kpgc.timerroot.ota

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

/** 256MB 安全上限（供顶层 GrowableBuffer 使用）。 */
private const val LZ4_MAX_IMAGE = 0x10000000

/** boot.img 页大小；内核段起点按此对齐。 */
private const val PAGE_SIZE = 4096

/**
 * 默认内核镜像虚拟基址（0xFFFFFFC080000000）。
 * 注意：该值超过 Long.MAX_VALUE，故用其有符号补码表示以保持位模式一致。
 */
private const val DEFAULT_IMAGE_BASE = -0x3F8000000L


private fun u16(d: ByteArray, o: Int): Int =
    (d[o].toInt() and 0xFF) or ((d[o + 1].toInt() and 0xFF) shl 8)

private fun u32(d: ByteArray, o: Int): Int =
    (d[o].toInt() and 0xFF) or
        ((d[o + 1].toInt() and 0xFF) shl 8) or
        ((d[o + 2].toInt() and 0xFF) shl 16) or
        ((d[o + 3].toInt() and 0xFF) shl 24)

/** 单字节搜索（替代 ByteArray.indexOf(Byte, Int)）。 */
private fun ByteArray.indexOfByte(b: Byte, from: Int): Int {
    for (i in from.coerceAtLeast(0) until size) {
        if (this[i] == b) return i
    }
    return -1
}

/** 子数组搜索（替代缺失的 ByteArray.indexOf(ByteArray, Int)）。 */
private fun ByteArray.indexOfBytes(sub: ByteArray, from: Int): Int {
    if (sub.isEmpty()) return from.coerceAtLeast(0)
    val limit = size - sub.size
    var i = from.coerceAtLeast(0)
    while (i <= limit) {
        var j = 0
        while (j < sub.size && this[i + j] == sub[j]) j++
        if (j == sub.size) return i
        i++
    }
    return -1
}

/**
 * 纯 Kotlin 版 boot.img → 内核信息解析器（Phase 3，方案 B）。
 *
 * 算法移植自 PC 端工具链：
 *   - tools/extract_offsets.py 的 decode_kernel_image / recover_kernel_phys_load
 *   - tools/btf_offsets.py 的 find_btf / Btf（结构体偏移解析）
 *   - make.py 的产出 schema（kernel_release / image_sha256 / struct_offsets）
 *
 * 当前覆盖（与 PC 端一一对应、已用真实 PKJ110_F27 boot.img 回归验证）：
 *   1. 解包 boot.img（Android v3/v4 头）→ 内核段；支持 LZ4-legacy / gzip / raw arm64 Image
 *   2. 从内核镜像提取 `linux_banner` → 内核 release（uname -r）
 *   3. 定位 BTF 段并解析关键结构体偏移：task_struct / cred / k_itimer
 *   4. kallsyms 全符号表提取（见 [KallsymsExtractor]）→ link_* 符号链接期地址
 *
 * 暂未覆盖（按开发文档"不懂得先放一边"）：
 *   - xbl_config.img 的 FDT 物理加载基址恢复（PC 端 recover_kernel_phys_load；
 *     page_offset 使用 SM8750 直接映射基址默认值，见 ImgToProfile）
 *   - 两节点环扫描 / boot_id 表定位（PC 端 direct_* 直接映射别名，APK profile 未使用）
 */
class BootImageParser {

    /** 解析结果。release 为 uname -r；structOffsets 来自 BTF；symbols 来自 kallsyms（可能为 null）。 */
    data class ExtractedKernelInfo(
        val release: String?,
        val imageSha256: String,
        val imageBytes: Int,
        val imageBase: Long,
        val hasBtf: Boolean,
        val structOffsets: StructOffsets?,
        val symbols: Map<String, Long>? = null,
        val symbolCount: Int = 0,
        val notes: List<String> = emptyList(),
        /** `struct cred` 完整布局（BTF 驱动）；导入 profile 时用于写 cred_* 字段。 */
        val credLayout: StructLayout? = null,
        /** 反汇编扫描出的 call site 与漏洞状态；kallsyms 不可用时为 null。 */
        val sites: SiteScan? = null,
        /** `task_security_struct.exec_sid` 的偏移（写 SELinux blob 时用）。 */
        val tsecExecSid: Long? = null,
    )

    /**
     * 反汇编扫描结果。
     *
     * 为什么要在设备侧扫：`timer_link` / `cred_link` / `task_alloc_link` 都是
     * 「某个 bl 的返回地址」，而这三条 bl 在函数内的偏移**随构建号变化**
     * （实测 6.1.141 的两个构建：do_timer_create 都是 +0xa4，但 copy_process
     * 一个是 +0x15c、另一个 +0x160；prepare_creds 的返回是 +0x20 而不是 +0x24）。
     * 写死偏移只能碰对某一个 build，扫出来才是通用的。
     */
    data class SiteScan(
        val timerLink: Long?,
        val credLink: Long?,
        val taskAllocLink: Long?,
        /** null = 判不了（缺符号）；true = 已修补，链不可用。 */
        val patched: Boolean?,
        /** taskAllocLink 是从哪个函数扫出来的（诊断用：copy_process / dup_task_struct …） */
        val taskAllocFunc: String? = null,
        /**
         * 符号表与镜像是否对得上（关键函数必须落在 paciasp/bti 上）。
         * false = kallsyms 解码与本镜像布局不符，此时所有 link 都不可信，
         * 绝不能拿去生成 conf —— 偏移错了是直接 panic，不是"大概能用"。
         */
        val symbolsAligned: Boolean = true,
    )

    data class StructOffsets(
        val taskStruct: TaskStructOffsets?,
        val cred: CredOffsets?,
        val kItimerSize: Long?,
    )

    data class TaskStructOffsets(
        val cred: Long,
        val realCred: Long,
        val pid: Long,
        val size: Long,
    )

    data class CredOffsets(
        val uid: Long,
        val gid: Long,
        val euid: Long,
        val capEffective: Long,
        val security: Long,
    )

    /**
     * 通用结构体布局：成员字节偏移 + 结构体大小，全部由镜像 BTF 解析得出。
     *
     * 用途：伪造 cred 页需要 `struct cred` 各字段的真实偏移，而该布局跨 KMI 可能变化，
     * 不能写死。任何内核只要带 BTF，即可用本方法得到本机真实布局。
     */
    data class StructLayout(
        val name: String,
        val size: Long,
        val memberOffsets: Map<String, Long>,
    )

    class ImgExtractError(message: String) : RuntimeException(message)


    private val ANDROID_MAGIC = byteArrayOf(0x41, 0x4E, 0x44, 0x52, 0x4F, 0x49, 0x44, 0x21) // "ANDROID!"
    private val LZ4_LEGACY_MAGIC = byteArrayOf(0x02, 0x21, 0x4C, 0x18)
    private val ARM64_IMAGE_MAGIC = byteArrayOf(0x41, 0x52, 0x4D, 0x64) // "ARM\x64"
    private val GZIP_MAGIC = byteArrayOf(0x1F.toByte(), 0x8B.toByte(), 0x08.toByte())


    fun parse(bootImg: ByteArray): ExtractedKernelInfo {
        val image = decodeKernelImage(bootImg)
        val release = extractRelease(image)
        val btfOffset = findBtf(image)
        val structOffsets = if (btfOffset >= 0) parseBtfStructOffsets(image, btfOffset) else null
        val credLayout = if (btfOffset >= 0) Btf(image, btfOffset).layout("cred") else null
        // memberBitOffset() 返回的是 bit 偏移，这里换算成字节（exec_sid 在 +8）
        val tsecExecSid = if (btfOffset >= 0)
            Btf(image, btfOffset).memberBitOffset("task_security_struct", "exec_sid")?.div(8)
        else null
        val notes = mutableListOf<String>()
        if (btfOffset < 0) notes += "No BTF section found in the kernel image; struct offsets are missing"
        if (release == null) notes += "Kernel release not extracted (linux_banner missing)"

        var symbols: Map<String, Long>? = null
        var symbolCount = 0
        var imageBase = DEFAULT_IMAGE_BASE
        try {
            val ks = KallsymsExtractor.extract(image)
            symbols = ks.symbols
            symbolCount = ks.numSyms
            imageBase = ks.imageBase
        } catch (e: Exception) {
            notes += "kallsyms extraction failed: ${e.message}"
        }

        val sites = try {
            symbols?.let { scanSites(image, imageBase, it) }
        } catch (e: Exception) {
            notes += "call-site scan failed: ${e.message}"
            null
        }
        if (sites?.patched == true) {
            notes += "⛔ This kernel is patched for CVE-2026-98260 (posix_cpu_timers_exit before exec_mmap or posixtimer_exec present); the injection chain is unavailable"
        }

        return ExtractedKernelInfo(
            release = release,
            imageSha256 = sha256(image),
            imageBytes = image.size,
            imageBase = imageBase,
            hasBtf = btfOffset >= 0,
            structOffsets = structOffsets,
            symbols = symbols,
            symbolCount = symbolCount,
            notes = notes,
            credLayout = credLayout,
            sites = sites,
            tsecExecSid = tsecExecSid,
        )
    }

    /**
     * 扫描链路依赖的 call site，并判断 CVE-2026-98260 是否已修补。
     *
     * 只做两件很轻的事：
     *   1. 在函数体里按 4 字节步进找 `bl`（opcode 0x94xxxxxx），把目标地址映射回符号名；
     *   2. 在 `begin_new_exec` 里比较 `posix_cpu_timers_exit` 与 `exec_mmap` 写锁的先后。
     * 不做完整反汇编，所以对指令编码的假设只有「BL 的 imm26 是相对当前 PC」这一条。
     */
    private fun scanSites(image: ByteArray, base: Long, symbols: Map<String, Long>): SiteScan {
        // 符号按地址排序，便于"函数结束 = 下一个符号地址"
        val addrs = symbols.entries.sortedBy { it.value }
        val byAddr = HashMap<Long, String>(addrs.size * 2)
        for (e in addrs) byAddr.putIfAbsent(e.value, e.key)
        val sorted = addrs.map { it.value }

        fun endOf(addr: Long): Long {
            var lo = 0; var hi = sorted.size - 1; var ans = sorted.size
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                if (sorted[mid] > addr) { ans = mid; hi = mid - 1 } else lo = mid + 1
            }
            return if (ans < sorted.size) sorted[ans] else addr + 0x4000
        }

        fun nameAt(addr: Long): String? {
            byAddr[addr]?.let { return it }
            // bl 目标通常正好是函数入口；个别会被 thunk 拆开，退一步取"不大于它的最近符号"
            var lo = 0; var hi = sorted.size - 1; var best: Long? = null
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                if (sorted[mid] <= addr) { best = sorted[mid]; lo = mid + 1 } else hi = mid - 1
            }
            return best?.takeIf { addr - it <= 0x40 }?.let { byAddr[it] }
        }

        /** 函数内第一条目标符号名满足 pred 的 bl，返回 (返回地址, 函数内偏移) */
        fun firstBl(func: String, pred: (String) -> Boolean): Pair<Long, Long>? {
            val start = symbols[func] ?: return null
            val end = endOf(start)
            var pc = start
            while (pc + 4 <= end) {
                val off = (pc - base).toInt()
                if (off < 0 || off + 4 > image.size) break
                val insn = ((image[off].toInt() and 0xFF)) or
                        ((image[off + 1].toInt() and 0xFF) shl 8) or
                        ((image[off + 2].toInt() and 0xFF) shl 16) or
                        ((image[off + 3].toInt() and 0xFF) shl 24)
                if ((insn and 0xFC000000.toInt()) == 0x94000000.toInt()) {
                    var imm = insn and 0x03FFFFFF
                    if (imm and 0x02000000 != 0) imm = imm or 0xFC000000.toInt()   // sign-extend 26 bits
                    val target = pc + imm.toLong() * 4
                    val nm = nameAt(target)
                    if (nm != null && pred(nm)) return (pc + 4) to (pc - start)
                }
                pc += 4
            }
            return null
        }

        /** 依次在多个候选函数里找，先命中的赢；返回值带上"在哪个函数里找到的"。 */
        fun firstBlAny(funcs: List<String>, pred: (String) -> Boolean): Triple<String, Long, Long>? {
            for (f in funcs) {
                val hit = firstBl(f, pred) ?: continue
                return Triple(f, hit.first, hit.second)
            }
            return null
        }

        // 符号落点校验：关键函数必须落在函数头（paciasp / bti）上。
        // 6.6 部分构建的 kallsyms 布局与本工具的解析假设不符，解出的地址会整体
        // 落在函数中间（实测 6.6.118：copy_process 偏 0x1bc、prepare_creds 偏 0x180）。
        // 这种镜像上扫出来的 link 全部不可信，必须整体放弃，而不是"扫不到就算了"。
        fun landsOnPrologue(func: String): Boolean? {
            val a = symbols[func] ?: return null
            val off = a - base
            if (off < 0 || off + 4 > image.size) return null
            val o = off.toInt()
            val w = (image[o].toLong() and 0xFF) or
                    ((image[o + 1].toLong() and 0xFF) shl 8) or
                    ((image[o + 2].toLong() and 0xFF) shl 16) or
                    ((image[o + 3].toLong() and 0xFF) shl 24)
            /*
             * 函数开头不止 paciasp/bti 两种：
             *   CFI/BTI 构建：paciasp / bti c / bti j / bti jc
             *   普通构建：  stp x29,x30,[sp,#-imm]! / sub sp,sp,#imm / mov x29,sp
             * 0.93 只认前两种，会把没开 CFI 的内核误判成"符号错位"，
             * 结果整份推导被拒——0.85 能用的机器升级后反而推不出来。
             */
            return when {
                w == 0xd503233fL || w == 0xd503245fL -> true   // paciasp / bti c
                w == 0xd503249fL || w == 0xd50324dfL -> true   // bti j / bti jc
                (w and 0xFFC07FFFL) == 0xA9807BFDL -> true     // stp x29,x30,[sp,#-imm]!
                (w and 0xFF8003FFL) == 0xD10003FFL -> true     // sub sp,sp,#imm
                w == 0x910003FDL -> true                        // mov x29,sp
                else -> false
            }
        }

        var landed = 0
        var probed = 0
        for (f in listOf("begin_new_exec", "do_timer_create", "prepare_creds", "copy_process")) {
            when (landsOnPrologue(f)) {
                true -> { landed++; probed++ }
                false -> probed++
                null -> {}
            }
        }
        if (probed > 0 && landed == 0) {
            return SiteScan(
                timerLink = null, credLink = null, taskAllocLink = null,
                patched = null, taskAllocFunc = null, symbolsAligned = false,
            )
        }

        val timer = firstBl("do_timer_create") { it.contains("kmem_cache_alloc") }
        val cred = firstBl("prepare_creds") { it.contains("kmem_cache_alloc") }
        /*
         * task_struct 的分配点**不一定**在 copy_process 里。dup_task_struct 是否被
         * 内联进 copy_process 完全取决于构建：
         *   6.1.157-…-gc2dad16af736 / 6.6.118 → 内联，bl 落在 copy_process+0x15c
         *   6.1.141-…-g43b5e9582321 / 6.1.145 K12s → 没内联，bl 在 dup_task_struct
         * 只扫 copy_process 会在后一类上直接判"没扫到"，白白丢掉整个 conf。
         */
        val taskFns = listOf("copy_process", "dup_task_struct", "kernel_clone", "_do_fork")
        val taskHit = firstBlAny(taskFns) { it.contains("kmem_cache_alloc_node") }
            /*
             * 少数构建把 alloc_task_struct_node 展开成不带 node 的形式。只有
             * dup_task_struct 能这么退——它整个函数只分配 task_struct，不会误判。
             */
            ?: firstBl("dup_task_struct") { it.contains("kmem_cache_alloc") }
                ?.let { Triple("dup_task_struct", it.first, it.second) }
        val task = taskHit?.let { it.second to it.third }

        // 漏洞状态：有 posixtimer_exec 一定是补丁版；否则看清理与写锁的先后
        val patched: Boolean? = when {
            symbols.containsKey("posixtimer_exec") -> true
            else -> {
                val pe = firstBl("begin_new_exec") { it == "posix_cpu_timers_exit" }
                val lk = firstBl("begin_new_exec") { it == "down_write_killable" }
                    ?: firstBl("begin_new_exec") { it == "mmap_write_lock_killable" }
                if (pe == null || lk == null) null else pe.second < lk.second
            }
        }

        return SiteScan(
            timerLink = timer?.first,
            credLink = cred?.first,
            taskAllocLink = task?.first,
            patched = patched,
            taskAllocFunc = taskHit?.first,
        )
    }

    /**
     * 通用结构体布局提取（入参为已解码的内核镜像，见 [decodeKernelImage]）。
     *
     * 不绑定任何版本：BTF 描述什么结构体就按什么结构体取，内核没变布局也不会变。
     */
    fun structLayout(image: ByteArray, structName: String): StructLayout? {
        val btfOffset = findBtf(image)
        if (btfOffset < 0) return null
        return Btf(image, btfOffset).layout(structName)
    }

    /** 便捷入口：直接从 boot.img 提结构体布局（内部先解包内核段）。 */
    fun structLayoutOf(bootImg: ByteArray, structName: String): StructLayout? =
        structLayout(decodeKernelImage(bootImg), structName)


    /**
     * boot.img / gzip Image / raw arm64 Image → 未压缩 arm64 Image。
     * 对应 PC 端 extract_offsets.decode_kernel_image。
     */
    fun decodeKernelImage(raw: ByteArray): ByteArray {
        if (raw.size >= 8 && raw.contentEqualsPrefix(ANDROID_MAGIC, 0)) {
            if (raw.size < 44) throw ImgExtractError("Incomplete Android boot header")
            val kernelSize = u32(raw, 8)
            val headerSize = u32(raw, 20)
            val version = u32(raw, 40)
            if (version != 3 && version != 4) {
                throw ImgExtractError("Unsupported boot header version $version (only v3/v4 are supported)")
            }
            val start = align(headerSize, PAGE_SIZE)
            val end = start + kernelSize
            if (end > raw.size) throw ImgExtractError("kernel section exceeds boot.img bounds")
            val kernel = raw.copyOfRange(start, end)
            if (kernel.size >= 4 && kernel.contentEqualsPrefix(LZ4_LEGACY_MAGIC, 0)) {
                return decompressLz4Legacy(kernel)
            }
            if (kernel.size >= 3 && kernel.contentEqualsPrefix(GZIP_MAGIC, 0)) {
                return gzipDecompress(kernel)
            }
            return kernel
        }
        if (raw.size >= 3 && raw.contentEqualsPrefix(GZIP_MAGIC, 0)) {
            return gzipDecompress(raw)
        }
        if (raw.size < 64 || !raw.contentEqualsPrefix(ARM64_IMAGE_MAGIC, 56)) {
            throw ImgExtractError("Input is neither an Android boot.img nor an arm64 Image")
        }
        return raw
    }

    /**
     * LZ4-legacy 帧 = magic(4) + 重复[ u32 块长度(小端) + 块数据 ]。
     *
     * 关键：内核镜像常被切成 5~6 个块（压缩后每块 4~5MB），必须**逐块解压再拼接**。
     * 旧实现直接 `kernel.copyOfRange(8, size)` 把「首块长度字段之后的全部字节」当成
     * 一个 block，结果只正确解出第一块；从第二块起，块长度字段被当作 LZ4 token 解析，
     * 解码彻底错位 —— 表现为：image 前段（linux_banner、BTF）完全正常，但后段的
     * kallsyms 全部丢失，profile 里 7 个 kallsyms 字段整组为空。
     */
    private fun decompressLz4Legacy(kernel: ByteArray): ByteArray {
        if (kernel.size < 8) throw ImgExtractError("LZ4 segment too short")
        val parts = ArrayList<ByteArray>()
        var pos = 4
        while (pos + 4 <= kernel.size) {
            var blockSize = u32(kernel, pos).toInt()
            pos += 4
            if (blockSize <= 0) break
            if (pos + blockSize > kernel.size) blockSize = kernel.size - pos
            if (blockSize <= 0) break
            parts.add(decompressLz4Block(kernel.copyOfRange(pos, pos + blockSize)))
            pos += blockSize
        }
        if (parts.isEmpty()) throw ImgExtractError("LZ4 frame contains no blocks")
        if (parts.size == 1) return parts[0]
        var total = 0
        for (p in parts) total += p.size
        val out = ByteArray(total)
        var o = 0
        for (p in parts) {
            p.copyInto(out, o)
            o += p.size
        }
        return out
    }

    /**
     * LZ4 block 格式解压（对应 PC 端 lz4.block.decompress）。
     * 与官方格式一致：token 高低 4 位分别控制 literal 长度与 match 长度，
     * match 拷贝允许重叠（逐字节前向复制）。
     */
    internal fun decompressLz4Block(src: ByteArray): ByteArray {
        val out = GrowableBuffer()
        var si = 0
        while (si < src.size) {
            val token = src[si].toInt() and 0xFF
            si++
            var litLen = token shr 4
            if (litLen == 15) {
                do {
                    val b = src[si].toInt() and 0xFF
                    si++
                    litLen += b
                } while (b == 255 && si < src.size)
            }
            if (si + litLen > src.size) throw ImgExtractError("LZ4 literal out of bounds")
            out.write(src, si, litLen)
            si += litLen
            if (si >= src.size) break
            val offset = (src[si].toInt() and 0xFF) or ((src[si + 1].toInt() and 0xFF) shl 8)
            si += 2
            var matchLen = (token and 0x0F) + 4
            if (matchLen == 4 + 15) {
                do {
                    val b = src[si].toInt() and 0xFF
                    si++
                    matchLen += b
                } while (b == 255 && si < src.size)
            }
            for (i in 0 until matchLen) {
                val b = out[out.size - offset]
                out.put(b)
            }
        }
        return out.toByteArray()
    }


    /** 对应 PC 端 make.py.extract_kernel_version / extract_offsets.derive 的 linux_banner 正则。 */
    private fun extractRelease(image: ByteArray): String? {
        val marker = "Linux version ".toByteArray(Charsets.US_ASCII)
        var i = image.indexOfBytes(marker, 0)
        while (i >= 0) {
            val start = i + marker.size
            var j = start
            while (j < image.size) {
                val c = image[j].toInt()
                if (c == 0 || c == '\r'.code || c == '\n'.code || c == ' '.code) break
                j++
            }
            if (j > start && image[start].toInt() in '0'.code..'9'.code) {
                return image.decodeToString(start, j, throwOnInvalidSequence = false)
            }
            i = image.indexOfBytes(marker, j)
        }
        return null
    }


    /** 对应 PC 端 btf_offsets.find_btf：搜索 BTF 魔数并校验头部。 */
    private fun findBtf(data: ByteArray): Int {
        val needle = byteArrayOf(0x9F.toByte(), 0xEB.toByte(), 0x01.toByte(), 0x00.toByte())
        var idx = 0
        var best = -1
        var bestTypeLen = 0
        while (true) {
            idx = data.indexOfBytes(needle, idx)
            if (idx < 0) break
            if (idx + 24 > data.size) {
                idx += 1
                continue
            }
            val magic = u16(data, idx)
            val hdrLen = u32(data, idx + 4)
            val typeOff = u32(data, idx + 8)
            val typeLen = u32(data, idx + 12)
            val strOff = u32(data, idx + 16)
            val strLen = u32(data, idx + 20)
            if (magic == BTF_MAGIC &&
                hdrLen == 24 &&
                typeLen in 1 until (64 shl 20) &&
                strLen in 1 until (16 shl 20) &&
                idx + hdrLen + typeLen + strLen <= data.size &&
                typeOff == 0 &&
                strOff == typeLen
            ) {
                if (typeLen > bestTypeLen) {
                    best = idx
                    bestTypeLen = typeLen
                }
            }
            idx += 1
        }
        return best
    }

    private fun parseBtfStructOffsets(image: ByteArray, btfOffset: Int): StructOffsets {
        val btf = Btf(image, btfOffset)
        val taskStruct = btf.structSize("task_struct")?.let { size ->
            TaskStructOffsets(
                cred = (btf.memberBitOffset("task_struct", "cred") ?: 0) / 8,
                realCred = (btf.memberBitOffset("task_struct", "real_cred") ?: 0) / 8,
                pid = (btf.memberBitOffset("task_struct", "pid") ?: 0) / 8,
                size = size,
            )
        }
        val cred = btf.memberBitOffset("cred", "uid")?.let { uid ->
            CredOffsets(
                uid = uid / 8,
                gid = (btf.memberBitOffset("cred", "gid") ?: 0) / 8,
                euid = (btf.memberBitOffset("cred", "euid") ?: 0) / 8,
                capEffective = (btf.memberBitOffset("cred", "cap_effective") ?: 0) / 8,
                security = (btf.memberBitOffset("cred", "security") ?: 0) / 8,
            )
        }
        val kItimerSize = btf.structSize("k_itimer")
        return StructOffsets(taskStruct, cred, kItimerSize)
    }


    private fun sha256(data: ByteArray): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(data).joinToString("") { "%02x".format(it) }
    }

    private fun align(value: Int, size: Int): Int = (value + size - 1) / size * size

    private fun gzipDecompress(raw: ByteArray): ByteArray =
        GZIPInputStream(ByteArrayInputStream(raw)).use { it.readBytes() }

    /** ByteArray 前缀比较工具（Kotlin 标准库无原生 prefix 匹配）。 */
    private fun ByteArray.contentEqualsPrefix(prefix: ByteArray, offset: Int): Boolean {
        if (offset < 0 || offset + prefix.size > this.size) return false
        for (i in prefix.indices) {
            if (this[offset + i] != prefix[i]) return false
        }
        return true
    }
}


private const val BTF_MAGIC: Int = 0xEB9F
private const val KIND_STRUCT = 4
private const val KIND_UNION = 5

/**
 * 最小 BTF 类型图解析（仅保留结构体偏移解析所需字段）。
 * 忠实移植自 PC 端 btf_offsets.Btf._parse 的推进逻辑。
 */
private class Btf(data: ByteArray, base: Int) {
    private val data = data
    private val body = base + 24 // hdr_len == 24
    private val strOff: Int
    private val typeLen: Int
    private val types = mutableListOf<BtfType>()

    init {
        strOff = u32(data, base + 16)
        typeLen = u32(data, base + 12)
        val typeOff = u32(data, base + 8)
        parse(body + typeOff)
    }

    private data class BtfType(
        val name: String,
        val kind: Int,
        val size: Int,
        val members: List<BtfMember>,
    )

    private data class BtfMember(val name: String, val bitOffset: Long)

    private fun string(off: Int): String {
        val start = body + strOff + off
        if (start < 0 || start >= data.size) return ""
        val end = data.indexOfByte(0, start)
        val e = if (end < 0 || end > data.size) data.size else end
        return data.decodeToString(start, e, throwOnInvalidSequence = false)
    }

    private fun parse(start: Int) {
        var pos = start
        val end = pos + typeLen
        while (pos + 12 <= end) {
            val nameOff = u32(data, pos)
            val info = u32(data, pos + 4)
            val size = u32(data, pos + 8)
            val kind = (info shr 24) and 0x1F
            val vlen = info and 0xFFFF
            val kflag = (info shr 31) and 1
            pos += 12
            val entry = BtfType(string(nameOff), kind, size, mutableListOf())
            if (kind == KIND_STRUCT || kind == KIND_UNION) {
                val members = entry.members as MutableList
                for (m in 0 until vlen) {
                    val mName = u32(data, pos)
                    val mOff = u32(data, pos + 8)
                    pos += 12
                    val bitOffset: Long = if (kflag == 1) (mOff and 0xFFFFFF).toLong() else mOff.toLong()
                    members.add(BtfMember(string(mName), bitOffset))
                }
            } else if (kind == 13) {
                pos += 8 * vlen
            } else if (kind == 6) {
                pos += 8 * vlen
            } else if (kind == 12) {
                pos += 12 * vlen
            } else if (kind == 15) {
                pos += 12 * vlen
            } else {
                pos += btfPayload(kind)
            }
            types.add(entry)
        }
    }

    private fun btfPayload(kind: Int): Int = when (kind) {
        1 -> 4
        3 -> 12
        14 -> 4
        else -> 0
    }

    fun structSize(name: String): Long? {
        val t = types.firstOrNull { it.kind == KIND_STRUCT && it.name == name } ?: return null
        return t.size.toLong()
    }

    fun memberBitOffset(structName: String, memberName: String): Long? {
        val t = types.firstOrNull { it.kind == KIND_STRUCT && it.name == structName } ?: return null
        return t.members.firstOrNull { it.name == memberName }?.bitOffset
    }

    /** 结构体成员字节偏移表 + 大小（结构体不存在时返回 null）。 */
    fun layout(structName: String): BootImageParser.StructLayout? {
        val t = types.firstOrNull { it.kind == KIND_STRUCT && it.name == structName } ?: return null
        return BootImageParser.StructLayout(
            name = structName,
            size = t.size.toLong(),
            memberOffsets = t.members.associate { it.name to it.bitOffset / 8 },
        )
    }
}


private class GrowableBuffer(initial: Int = 1 shl 20) {
    private var data = ByteArray(initial)
    var size = 0
        private set

    operator fun get(i: Int): Byte = data[i]

    fun ensure(extra: Int) {
        if (size + extra <= data.size) return
        var n = data.size
        while (n < size + extra) n = if (n < 1) 1 else n * 2
        if (n > LZ4_MAX_IMAGE) throw BootImageParser.ImgExtractError("LZ4 decompression exceeds the safety limit")
        data = data.copyInto(ByteArray(n))
    }

    fun write(src: ByteArray, off: Int, len: Int) {
        ensure(len)
        src.copyInto(data, size, off, off + len)
        size += len
    }

    fun put(b: Byte) {
        ensure(1)
        data[size] = b
        size++
    }

    fun toByteArray(): ByteArray = data.copyOf(size)
}
