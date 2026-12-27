package com.openxcloud.auth

import org.json.JSONArray
import org.json.JSONObject

data class ParsedCookie(
    val name: String,
    val value: String,
    val domain: String = "",
    val path: String = "/",
    val expiresAtSec: Long = 0L,
)

data class ParsedMicrosoftCookies(
    val format: CookieFormat,
    val cookies: List<ParsedCookie>,
) {
    fun headerFor(host: String): String {
        val target = host.trim().lowercase()
        val chosen = LinkedHashMap<String, String>()
        for (cookie in cookies) {
            if (cookie.name.isBlank()) continue
            val dom = cookie.domain.trim().lowercase().removePrefix(".")
            val matches = dom.isEmpty() || target == dom || target.endsWith(".$dom")
            if (matches) {
                chosen[cookie.name] = cookie.value
            }
        }
        return chosen.entries.joinToString("; ") { (k, v) -> "$k=$v" }
    }

    fun hasMicrosoftSessionCookie(): Boolean {
        if (cookies.isEmpty()) return false
        return cookies.any { it.name in KNOWN_MS_SESSION_COOKIES && it.value.isNotBlank() }
    }

    fun namesSummary(): String = cookies.map { it.name }.distinct().take(12).joinToString(", ")

    companion object {
        private val KNOWN_MS_SESSION_COOKIES = setOf(
            "__Host-MSAAUTH",
            "MSAAUTH",
            "MSPSec",
            "MSPOK",
            "MSPAuth",
            "MSPProf",
            "MSPPERS",
            "PPAuth",
            "WLSSC",
            "RPSAuth",
            "ESTSAUTH",
            "ESTSAUTHPERSISTENT",
        )
    }
}

enum class CookieFormat(val label: String) {
    NETSCAPE_TXT("cookies.txt (Netscape)"),
    RAW_HEADER("Cookie header"),
    JSON_EXPORT("JSON export"),
}

/**
 * Parses Microsoft login cookies from:
 * 1. Netscape cookies.txt files (7 tab-separated columns, supporting #HttpOnly_ prefix)
 * 2. JSON arrays exported by browser extensions (e.g. Cookie-Editor)
 * 3. Raw HTTP Cookie header strings copied to clipboard
 */
object CookieParser {
    private val ALLOWED_DOMAIN_SUFFIXES = listOf(
        "live.com",
        "microsoftonline.com",
        "microsoft.com",
        "xbox.com",
        "xboxlive.com",
    )

    fun parse(
        raw: String,
        nowEpochSec: Long = System.currentTimeMillis() / 1000L,
    ): ParsedMicrosoftCookies {
        val text = raw.removePrefix("\uFEFF").trim()
        require(text.isNotEmpty()) { "Cookie input is empty." }

        return when {
            text.startsWith("[") || text.startsWith("{") -> parseJson(text, nowEpochSec)
            looksLikeNetscape(text) -> parseNetscape(text, nowEpochSec)
            else -> parseHeader(text)
        }
    }

    private fun looksLikeNetscape(text: String): Boolean =
        text.lineSequence().any { line ->
            val t = line.trim()
            t.isNotEmpty() && (!t.startsWith("#") || t.startsWith("#HttpOnly_")) && t.contains('\t')
        }

    private fun parseNetscape(text: String, nowEpochSec: Long): ParsedMicrosoftCookies {
        val result = mutableListOf<ParsedCookie>()
        for (rawLine in text.lineSequence()) {
            var line = rawLine.trimEnd('\r', '\n')
            if (line.isBlank()) continue
            if (line.startsWith("#HttpOnly_")) {
                line = line.removePrefix("#HttpOnly_")
            } else if (line.trimStart().startsWith("#")) {
                continue
            }
            val cols = line.split('\t')
            if (cols.size < 7) continue
            val domain = cols[0].trim()
            val path = cols[2].trim().ifEmpty { "/" }
            val expires = cols[4].trim().toLongOrNull() ?: 0L
            val name = cols[5].trim()
            val value = cols[6].trim()
            if (name.isEmpty()) continue
            if (expires in 1..nowEpochSec) continue
            if (!isAllowedDomain(domain)) continue
            result.add(ParsedCookie(name = name, value = value, domain = domain, path = path, expiresAtSec = expires))
        }
        return ParsedMicrosoftCookies(CookieFormat.NETSCAPE_TXT, result)
    }

    private fun parseJson(text: String, nowEpochSec: Long): ParsedMicrosoftCookies {
        val array = if (text.startsWith("[")) {
            JSONArray(text)
        } else {
            val obj = JSONObject(text)
            obj.optJSONArray("cookies") ?: JSONArray().put(obj)
        }
        val result = mutableListOf<ParsedCookie>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val name = obj.optString("name", "").trim()
            val value = obj.optString("value", "")
            val domain = obj.optString("domain", "").trim()
            val path = obj.optString("path", "/").ifBlank { "/" }
            val expires = obj.optDouble("expirationDate", 0.0).toLong()
            if (name.isEmpty()) continue
            if (expires in 1..nowEpochSec) continue
            if (domain.isNotEmpty() && !isAllowedDomain(domain)) continue
            result.add(ParsedCookie(name = name, value = value, domain = domain, path = path, expiresAtSec = expires))
        }
        return ParsedMicrosoftCookies(CookieFormat.JSON_EXPORT, result)
    }

    private fun parseHeader(text: String): ParsedMicrosoftCookies {
        val cleaned = text
            .replaceFirst(Regex("(?i)^cookie\\s*:\\s*"), "")
            .replace(Regex("[\\r\\n]+"), "; ")
        val result = mutableListOf<ParsedCookie>()
        for (part in cleaned.split(';')) {
            val idx = part.indexOf('=')
            if (idx <= 0) continue
            val name = part.substring(0, idx).trim()
            val value = part.substring(idx + 1).trim()
            if (name.isEmpty() || name.contains(' ')) continue
            result.add(ParsedCookie(name = name, value = value))
        }
        return ParsedMicrosoftCookies(CookieFormat.RAW_HEADER, result)
    }

    private fun isAllowedDomain(domain: String): Boolean {
        val clean = domain.trim().lowercase().removePrefix(".")
        if (clean.isEmpty()) return false
        return ALLOWED_DOMAIN_SUFFIXES.any { suffix -> clean == suffix || clean.endsWith(".$suffix") }
    }
}
