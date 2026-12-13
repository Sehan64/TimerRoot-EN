package com.kpgc.timerroot.ota

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * 用标准 HttpURLConnection 读远端文件的任意字节区间。
 *
 * OTA 包动辄几个 GB，但 boot 分区在 payload 里只占几十 MB，所以整条链路
 * 都靠 Range 请求：先读 24 字节的 payload header，再读 manifest，最后只下载
 * boot 的那几个 block。没有 Range 支持的服务器（返回 200 而不是 206）会被
 * 当成失败 —— 那种情况只能退回本地镜像。
 *
 * 原实现（GhostLock）用协程把阻塞 IO 挪到 IO 线程；这里整条链本来就在
 * 后台 Thread 里跑，所以改成阻塞版，省掉 coroutines 依赖。
 */
class HttpRangeReader(
    private val connectTimeoutMs: Int = 15000,
    private val readTimeoutMs: Int = 30000,
    private val userAgent: String = "Dalvik/2.1.0 (Linux; Android) TimerRoot"
) {

    /**
     * 最后一次非 2xx 的原因。
     *
     * 之前 read() 只返回 null，上层只能报"读不到文件尾部"，把 403/过期链接
     * 说成"zip 不像 OTA"。真实原因（例如 OpenCDN 的 AccessDenied / 链接过期）
     * 在响应体里，这里顺手记下来给上层拼进错误信息。
     */
    @Volatile
    var lastError: String? = null
        private set

    private fun open(urlStr: String, headers: Map<String, String>): HttpURLConnection {
        var currentUrl = urlStr
        var redirects = 0
        while (redirects < 6) {
            val conn = URL(currentUrl).openConnection() as HttpURLConnection
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", userAgent)
            for ((k, v) in headers) {
                conn.setRequestProperty(k, v)
            }
            conn.connect()
            val code = conn.responseCode
            if (code in 301..303 || code in 307..308) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (!location.isNullOrBlank()) {
                    currentUrl = if (location.startsWith("http://", true)
                        || location.startsWith("https://", true)
                    ) {
                        location
                    } else {
                        URL(URL(currentUrl), location).toString()
                    }
                    redirects++
                    continue
                }
            }
            return conn
        }
        throw IOException("Too many redirects: $urlStr")
    }

    /** 文件总长度；服务器不返回 Content-Range / Content-Length 时返回 null。 */
    fun fileLength(url: String): Long? {
        return try {
            val conn = open(url, mapOf("Range" to "bytes=0-0"))
            try {
                /*
                 * 先看状态码：403/404 时服务器照样会回 Content-Length（错误页的
                 * 长度，实测 150 字节），把它当成"文件长度"就会得到一堆莫名其妙的
                 * 后续报错——之前日志里"远端文件 150 B"就是这么来的。
                 */
                val code = conn.responseCode
                if (code !in 200..299) {
                    lastError = describeError(conn, code, url)
                    return null
                }
                val contentRange = conn.getHeaderField("Content-Range")
                if (contentRange != null) {
                    val slash = contentRange.lastIndexOf('/')
                    if (slash != -1) {
                        contentRange.substring(slash + 1).trim().toLongOrNull()?.let {
                            if (it > 0) {
                                return it
                            }
                        }
                    }
                }
                val length = conn.contentLengthLong
                if (length > 0) length else null
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            null
        }
    }


    /** 把 HTTP 错误变成一句能直接给用户看的话。 */
    private fun describeError(conn: HttpURLConnection, code: Int, url: String): String {
        val body = runCatching {
            conn.errorStream?.let { st ->
                val buf = ByteArray(256)
                val n = st.read(buf)
                if (n > 0) String(buf, 0, n, Charsets.UTF_8).trim() else ""
            }
        }.getOrNull().orEmpty()
        if (code == 403) {
            val exp = Regex("[?&]Expires=(\\d+)").find(url)?.groupValues?.get(1)?.toLongOrNull()
            val now = System.currentTimeMillis() / 1000
            if (exp != null) {
                val whenStr = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
                    .format(java.util.Date(exp * 1000))
                return if (now > exp) {
                    "HTTP 403: OTA link expired (Expires=$whenStr); get a new download link"
                } else {
                    "HTTP 403: link rejected (Expires=$whenStr is still in the future; possibly a signature/permission issue)"
                }
            }
            return "HTTP 403: link rejected (signature invalid or expired; fetch it again)"
        }
        if (code == 404) {
            return "HTTP 404: the file does not exist"
        }
        val head = body.replace(Regex("\\s+"), " ").take(120)
        return "HTTP " + code + (if (head.isEmpty()) "" else ": " + head)
    }

    /** 读 [start, start+size) 这一段；失败返回 null。 */
    fun read(url: String, start: Long, size: Int): ByteArray? {
        if (size == 0) {
            return ByteArray(0)
        }
        if (size < 0 || start < 0) {
            return null
        }
        return try {
            val conn = open(url, mapOf("Range" to "bytes=$start-${start + size - 1}"))
            try {
                val code = conn.responseCode
                if (code == 200 && start > 0) {
                    // 服务器忽略了 Range，从头开始发的 —— 不能当成分片
                    lastError = "Server does not support Range (returned 200 with the whole file)"
                    return null
                }
                if (code !in 200..299) {
                    lastError = describeError(conn, code, url)
                    return null
                }
                val stream = conn.inputStream
                val buffer = ByteArray(size)
                var total = 0
                while (total < size) {
                    val n = stream.read(buffer, total, size - total)
                    if (n == -1) {
                        break
                    }
                    total += n
                }
                if (total == size) buffer else buffer.copyOf(total)
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            null
        }
    }
}
