package com.openxcloud.auth

import com.openxcloud.diagnostics.Diagnostics
import com.openxcloud.ui.SettingsStore
import com.openxcloud.ui.SignInCountry

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

data class DeviceCodeResponse(
    val userCode: String,
    val deviceCode: String,
    val verificationUri: String,
    val expiresIn: Int,
    val interval: Int,
    val message: String,
)

data class CloudRegion(
    val name: String,
    val baseUri: String,
    val isDefault: Boolean,
)

data class XCloudSessionAuth(
    val gsToken: String,
    val host: String,
    val regions: List<CloudRegion>,
    val expiresAtMs: Long,
)

class AuthRepository(private val context: Context) {
    companion object {
        private const val TAG = "XCloudAuth"
        private const val CLIENT_ID = "1f907974-e22b-4810-a9de-d9647380c97e"
        private const val SCOPE = "xboxlive.signin openid profile offline_access"
        private const val COOKIE_REDIRECT_URI = "https://www.xbox.com/auth/msa?action=loggedIn"
        private const val COOKIE_AUTHORIZE_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize"
        private const val COOKIE_MAX_REDIRECTS = 5
        private const val COOKIE_UA = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
        private const val PREFS_NAME = "xcloud_tv_auth"
        private const val KEY_REFRESH_TOKEN = "refresh_token"
        private const val KEY_SAVED_COOKIE = "saved_ms_cookie"
        private const val KEY_SELECTED_REGION = "selected_region_host"
        private const val KEY_SESSION = "gssv_session"
        private const val KEY_GAMERTAG = "gamertag"
        private const val KEY_GAMERPIC = "gamerpic"
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    /** Reads the gamertag and gamerpic out of a profile settings payload. */
    internal fun parseProfile(body: String): Pair<String, String> {
        val users = runCatching { JSONObject(body).optJSONArray("profileUsers") }.getOrNull()
            ?: return "" to ""
        val settings = users.optJSONObject(0)?.optJSONArray("settings") ?: return "" to ""
        val values = HashMap<String, String>()
        for (i in 0 until settings.length()) {
            val entry = settings.optJSONObject(i) ?: continue
            values[entry.optString("id")] = entry.optString("value")
        }
        val tag = values["Gamertag"].orEmpty()
        val pic = values["GameDisplayPicRaw"].orEmpty().ifBlank { values["DisplayPicRaw"].orEmpty() }
        return tag to pic
    }

    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val http = com.openxcloud.net.Http.client

    fun hasSavedRefreshToken(): Boolean = !prefs.getString(KEY_REFRESH_TOKEN, null).isNullOrBlank()

    fun getPreferredRegionHost(): String? = prefs.getString(KEY_SELECTED_REGION, null)

    fun setPreferredRegionHost(host: String?) {
        prefs.edit().apply {
            if (host.isNullOrBlank()) remove(KEY_SELECTED_REGION) else putString(KEY_SELECTED_REGION, host)
        }.apply()
    }

    fun clearAuth() {
        prefs.edit().remove(KEY_REFRESH_TOKEN).remove(KEY_SAVED_COOKIE).remove(KEY_SESSION).remove(KEY_GAMERTAG).apply()
    }

    /** The Xbox Live gamertag seen at the last login, for the account row in the app menu. */
    fun gamertag(): String? = prefs.getString(KEY_GAMERTAG, null)?.takeIf { it.isNotBlank() }

    /** The account's own gamerpic, as Xbox serves it; null until it has been fetched once. */
    fun gamerpic(): String? = prefs.getString(KEY_GAMERPIC, null)?.takeIf { it.isNotBlank() }

    /**
     * The GSSV session minted by the last login. The token lives about an hour, and refreshing it
     * costs four sequential Microsoft round trips, so a relaunch inside that window reuses it
     * instead of signing in again.
     */
    fun cachedSession(): XCloudSessionAuth? {
        val raw = prefs.getString(KEY_SESSION, null) ?: return null
        val auth = runCatching { decodeSession(JSONObject(raw)) }.getOrNull()
        if (auth == null || auth.expiresAtMs - 60_000L <= System.currentTimeMillis()) return null
        return auth
    }

    private fun saveSession(auth: XCloudSessionAuth): XCloudSessionAuth {
        val json = JSONObject().apply {
            put("gsToken", auth.gsToken)
            put("host", auth.host)
            put("expiresAtMs", auth.expiresAtMs)
            put("regions", JSONArray().apply {
                auth.regions.forEach { region ->
                    put(JSONObject().apply {
                        put("name", region.name)
                        put("baseUri", region.baseUri)
                        put("isDefault", region.isDefault)
                    })
                }
            })
        }
        prefs.edit().putString(KEY_SESSION, json.toString()).apply()
        return auth
    }

    private fun decodeSession(json: JSONObject): XCloudSessionAuth {
        val regions = mutableListOf<CloudRegion>()
        val array = json.optJSONArray("regions")
        if (array != null) {
            for (i in 0 until array.length()) {
                val region = array.optJSONObject(i) ?: continue
                val baseUri = region.optString("baseUri", "")
                if (baseUri.isNotBlank()) {
                    regions.add(
                        CloudRegion(
                            name = region.optString("name", baseUri),
                            baseUri = baseUri,
                            isDefault = region.optBoolean("isDefault", false),
                        ),
                    )
                }
            }
        }
        return XCloudSessionAuth(
            gsToken = json.getString("gsToken"),
            host = json.optString("host", regions.firstOrNull()?.baseUri.orEmpty()),
            regions = regions,
            expiresAtMs = json.optLong("expiresAtMs", 0L),
        )
    }

    /**
     * Exchanges the saved MSA refresh token for the short-lived MSAL console/cloud transfer token (LPT)
     * required by xCloud's `/v5/sessions/cloud/{id}/connect` when a session enters `ReadyToConnect`.
     */
    suspend fun getMsalTransferToken(): String = withContext(Dispatchers.IO) {
        val transferScope = "service::http://Passport.NET/purpose::PURPOSE_XBOX_CLOUD_CONSOLE_TRANSFER_TOKEN"
        val errors = mutableListOf<String>()

        // 1. Coba langsung pakai cookie jika user login via cookie (paling andal untuk SPA token)
        val savedCookie = prefs.getString(KEY_SAVED_COOKIE, null)
        if (!savedCookie.isNullOrBlank()) {
            try {
                val parsed = CookieParser.parse(savedCookie)
                val (verifier, challenge) = generatePkcePair()
                val codeScope = "$transferScope openid profile offline_access"
                val code = requestAuthCodeWithCookies(parsed, challenge, codeScope)
                val body = FormBody.Builder()
                    .add("client_id", CLIENT_ID)
                    .add("grant_type", "authorization_code")
                    .add("code", code)
                    .add("redirect_uri", COOKIE_REDIRECT_URI)
                    .add("code_verifier", verifier)
                    .add("scope", transferScope)
                    .build()
                val req = Request.Builder()
                    .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
                    .header("Origin", "https://www.xbox.com")
                    .header("Cache-Control", "no-store, must-revalidate, no-cache")
                    .post(body)
                    .build()
                http.newCall(req).execute().use { resp ->
                    val txt = resp.body?.string().orEmpty()
                    if (resp.isSuccessful) {
                        return@withContext JSONObject(txt).getString("access_token")
                    }
                    errors.add("cookie-lpt(${resp.code}): ${txt.take(180)}")
                }
            } catch (e: Exception) {
                errors.add("cookie-lpt: ${e.message}")
            }
        }

        // 2. Fallback pakai refresh_token (jalur bawaan Device Code)
        val refreshToken = prefs.getString(KEY_REFRESH_TOKEN, null)
        if (!refreshToken.isNullOrBlank()) {
            val attempts = listOf(
                "https://login.microsoftonline.com/consumers/oauth2/v2.0/token" to true,
                "https://login.live.com/oauth20_token.srf" to true,
            )
            for ((url, withOrigin) in attempts) {
                val body = FormBody.Builder()
                    .add("client_id", CLIENT_ID)
                    .add("scope", transferScope)
                    .add("grant_type", "refresh_token")
                    .add("refresh_token", refreshToken)
                    .build()
                val req = Request.Builder()
                    .url(url)
                    .apply { if (withOrigin) header("Origin", "https://www.xbox.com") }
                    .post(body)
                    .build()
                val res = http.newCall(req).execute().use { resp ->
                    resp.isSuccessful to (resp.code to resp.body?.string().orEmpty())
                }
                if (res.first) {
                    val json = JSONObject(res.second.second)
                    val rotated = json.optString("refresh_token", "")
                    if (rotated.isNotBlank()) {
                        prefs.edit().putString(KEY_REFRESH_TOKEN, rotated).apply()
                    }
                    return@withContext json.getString("access_token")
                }
                errors.add("${url.substringAfter("//").substringBefore("/")}(${res.second.first}): ${res.second.second.take(180)}")
            }
        }

        throw IOException("MSAL transfer token failed: " + errors.joinToString(" | "))
    }

    suspend fun startDeviceCodeAuth(): DeviceCodeResponse = withContext(Dispatchers.IO) {
        val body = FormBody.Builder()
            .add("client_id", CLIENT_ID)
            .add("scope", SCOPE)
            .build()
        val req = Request.Builder()
            .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode")
            .post(body)
            .build()
        http.newCall(req).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) throw IOException("Device code failed (${resp.code}): $txt")
            val json = JSONObject(txt)
            DeviceCodeResponse(
                userCode = json.getString("user_code"),
                deviceCode = json.getString("device_code"),
                verificationUri = json.optString("verification_uri", "https://microsoft.com/devicelogin"),
                expiresIn = json.optInt("expires_in", 900),
                interval = json.optInt("interval", 5),
                message = json.optString("message", ""),
            )
        }
    }

    suspend fun pollDeviceCodeAndLogin(deviceCode: DeviceCodeResponse): XCloudSessionAuth = withContext(Dispatchers.IO) {
        val deadline = System.currentTimeMillis() + deviceCode.expiresIn * 1000L
        var intervalMs = (deviceCode.interval.coerceAtLeast(1)) * 1000L
        // Poll straight away as well as on the server's interval: most approvals land in the first
        // few seconds, and waiting a full interval made the app look stuck.
        var firstAttempt = true

        while (System.currentTimeMillis() < deadline) {
            delay(if (firstAttempt) 1000L else intervalMs)
            firstAttempt = false
            val body = FormBody.Builder()
                .add("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
                .add("client_id", CLIENT_ID)
                .add("device_code", deviceCode.deviceCode)
                .build()
            val req = Request.Builder()
                .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
                .post(body)
                .build()
            val resp = try {
                http.newCall(req).execute()
            } catch (e: IOException) {
                // A DNS blip or a Wi-Fi/mobile handover must not end the sign-in.
                Log.w(TAG, "Polling retry after network error: ${e.message}")
                continue
            }
            resp.use { answer ->
                val txt = answer.body?.string().orEmpty()
                val successful = answer.isSuccessful
                if (successful) {
                    val json = JSONObject(txt)
                    val accessToken = json.getString("access_token")
                    val refreshToken = json.optString("refresh_token", "")
                    if (refreshToken.isNotBlank()) {
                        prefs.edit().putString(KEY_REFRESH_TOKEN, refreshToken).putString(KEY_SAVED_COOKIE, rawCookie).apply()
                    }
                    return@withContext retrying { exchangeAccessTokenForXCloud(accessToken) }
                }
                val err = runCatching { JSONObject(txt).optString("error") }.getOrDefault("")
                when (err) {
                    "authorization_pending" -> Unit
                    "slow_down" -> intervalMs += 2000L
                    else -> throw IOException("OAuth polling failed ($err): $txt")
                }
            }
        }
        throw IOException("Device code expired before sign-in completed.")
    }

    /** Retries transient network failures; DNS blips are common on mobile. */
    private suspend fun <T> retrying(times: Int = 3, block: () -> T): T {
        var attempt = 0
        while (true) {
            try {
                return block()
            } catch (e: IOException) {
                attempt++
                if (attempt >= times) throw e
                Log.w(TAG, "Retrying after ${e.message} (attempt $attempt/$times)")
                delay(500L * attempt)
            }
        }
    }

    /**
     * Exchanges Microsoft session cookies (from a Netscape cookies.txt file, JSON export, or raw
     * Cookie header pasted from the clipboard) for an OAuth2 authorization code via silent PKCE
     * redirects without a WebView, then exchanges that code for access + refresh tokens so that
     * `getMsalTransferToken()` continues to work during xCloud `ReadyToConnect`.
     */
    suspend fun loginWithCookie(rawCookie: String): XCloudSessionAuth = withContext(Dispatchers.IO) {
        val parsed = runCatching { CookieParser.parse(rawCookie) }
            .getOrElse { throw IOException("Could not parse cookie input: ${it.message}", it) }
        if (parsed.cookies.isEmpty()) {
            throw IOException("No valid Microsoft cookies found in the provided input.")
        }
        if (!parsed.hasMicrosoftSessionCookie()) {
            throw IOException("Input does not contain a Microsoft auth cookie (e.g. __Host-MSAAUTH, MSPOK, PPAuth, or WLSSC).")
        }

        val (codeVerifier, codeChallenge) = generatePkcePair()
        val authCode = requestAuthCodeWithCookies(parsed, codeChallenge)

        val body = FormBody.Builder()
            .add("client_id", CLIENT_ID)
            .add("grant_type", "authorization_code")
            .add("code", authCode)
            .add("redirect_uri", COOKIE_REDIRECT_URI)
            .add("code_verifier", codeVerifier)
            .add("scope", SCOPE)
            .build()
        val req = Request.Builder()
            .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
            .header("Cache-Control", "no-store, must-revalidate, no-cache")
            .header("Origin", "https://www.xbox.com")
            .post(body)
            .build()
        val (accessToken, refreshToken) = http.newCall(req).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw IOException("Cookie OAuth token exchange failed (${resp.code}): ${txt.take(240)}")
            }
            val json = JSONObject(txt)
            json.getString("access_token") to json.optString("refresh_token", "")
        }
        if (refreshToken.isBlank()) {
            throw IOException("Microsoft did not return a refresh_token; streaming requires it for MSAL transfer.")
        }
        prefs.edit().putString(KEY_REFRESH_TOKEN, refreshToken).apply()
        retrying { exchangeAccessTokenForXCloud(accessToken) }
    }

    private fun requestAuthCodeWithCookies(
        parsed: ParsedMicrosoftCookies,
        codeChallenge: String,
        scope: String = SCOPE,
    ): String {
        val noRedirectClient = http.newBuilder()
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
        val jar = LinkedHashMap<String, String>()
        var currentUrl = COOKIE_AUTHORIZE_URL +
            "?client_id=" + urlEncode(CLIENT_ID) +
            "&response_type=code" +
            "&redirect_uri=" + urlEncode(COOKIE_REDIRECT_URI) +
            "&scope=" + urlEncode(scope) +
            "&response_mode=query" +
            "&prompt=none" +
            "&code_challenge=" + urlEncode(codeChallenge) +
            "&code_challenge_method=S256"

        for (hop in 0 until COOKIE_MAX_REDIRECTS + 3) {
            val uri = URI(currentUrl)
            val host = uri.host?.lowercase().orEmpty()
            val allowedHost = host == "login.live.com" ||
                host.endsWith(".login.live.com") ||
                host == "login.microsoftonline.com" ||
                host.endsWith(".login.microsoftonline.com") ||
                host == "www.xbox.com" ||
                host.endsWith(".xbox.com")
            if (!allowedHost) {
                throw IOException("Unexpected redirect host during cookie sign-in: $host")
            }

            // Gabungkan cookie hasil parse + Set-Cookie dari hop sebelumnya
            val merged = LinkedHashMap<String, String>()
            val baseHeader = parsed.headerFor(host)
            if (baseHeader.isNotBlank()) {
                for (part in baseHeader.split(';')) {
                    val eq = part.indexOf('=')
                    if (eq > 0) merged[part.substring(0, eq).trim()] = part.substring(eq + 1).trim()
                }
            }
            for ((k, v) in jar) merged[k] = v
            val cookieHeader = merged.entries.joinToString("; ") { (k, v) -> "$k=$v" }

            val req = Request.Builder()
                .url(currentUrl)
                .apply { if (cookieHeader.isNotBlank()) header("Cookie", cookieHeader) }
                .header("User-Agent", COOKIE_UA)
                .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                .header("Cache-Control", "no-store")
                .get()
                .build()
            val (httpCode, nextLocation, setCookies, bodySnippet) = noRedirectClient.newCall(req).execute().use { resp ->
                val loc = resp.header("Location")
                val cookies = resp.headers("Set-Cookie")
                val snippet = if (loc == null) resp.body?.string().orEmpty().take(800) else ""
                listOf(resp.code.toString(), loc.orEmpty(), cookies, snippet)
            }
            @Suppress("UNCHECKED_CAST")
            for (sc in setCookies as List<String>) {
                val nv = sc.substringBefore(';')
                val eq = nv.indexOf('=')
                if (eq > 0) jar[nv.substring(0, eq).trim()] = nv.substring(eq + 1).trim()
            }
            val loc = nextLocation as String
            if (loc.isBlank()) {
                val hr = Regex("HR=0x[0-9A-Fa-f]+").find(bodySnippet as String)?.value ?: ""
                val extra = if (hr.isNotEmpty()) " ($hr)" else ""
                throw IOException("HTTP $httpCode at $host with no redirect$extra. Format=${parsed.format.label}.")
            }

            val resolved = if (loc.startsWith("http", ignoreCase = true)) {
                loc
            } else {
                uri.resolve(loc).toString()
            }
            extractQueryParam(resolved, "code")?.let { return it }
            extractQueryParam(resolved, "error")?.let { err ->
                val desc = extractQueryParam(resolved, "error_description").orEmpty()
                throw IOException("Cookie sign-in rejected ($err): ${desc.take(180)}")
            }
            currentUrl = resolved
        }
        throw IOException("Too many redirects during cookie sign-in; cookie may be expired.")
    }

    private fun generatePkcePair(): Pair<String, String> {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val enc = Base64.getUrlEncoder().withoutPadding()
        val verifier = enc.encodeToString(bytes)
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(StandardCharsets.US_ASCII))
        val challenge = enc.encodeToString(digest)
        return verifier to challenge
    }

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name())

    private fun extractQueryParam(url: String, key: String): String? {
        val uri = runCatching { URI(url) }.getOrNull() ?: return null
        val parts = listOfNotNull(uri.rawQuery, uri.rawFragment)
        for (raw in parts) {
            for (pair in raw.split('&')) {
                val eq = pair.indexOf('=')
                if (eq <= 0) continue
                val k = pair.substring(0, eq)
                if (k == key) {
                    return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8.name())
                        .takeIf { it.isNotBlank() }
                }
            }
        }
        return null
    }

    suspend fun refreshAndLogin(): XCloudSessionAuth = withContext(Dispatchers.IO) {
        val refreshToken = prefs.getString(KEY_REFRESH_TOKEN, null)
            ?: throw IOException("No saved refresh token.")
        val body = FormBody.Builder()
            .add("client_id", CLIENT_ID)
            .add("grant_type", "refresh_token")
            .add("refresh_token", refreshToken)
            .add("scope", SCOPE)
            .build()
        val req = Request.Builder()
            .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
            .header("Cache-Control", "no-store, must-revalidate, no-cache")
            .header("Origin", "https://www.xbox.com")
            .post(body)
            .build()
        http.newCall(req).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                if (resp.code == 400) clearAuth()
                throw IOException("Token refresh failed (${resp.code}): $txt")
            }
            val json = JSONObject(txt)
            val newRefresh = json.optString("refresh_token", "")
            if (newRefresh.isNotBlank()) {
                prefs.edit().putString(KEY_REFRESH_TOKEN, newRefresh).apply()
            }
            retrying { exchangeAccessTokenForXCloud(json.getString("access_token")) }
        }
    }

    /**
     * The gamertag for an account that signed in before it was collected, without minting a whole
     * new GSSV session for it.
     */
    suspend fun resolveGamertag(): String? = withContext(Dispatchers.IO) {
        val refreshToken = prefs.getString(KEY_REFRESH_TOKEN, null) ?: return@withContext null
        val body = FormBody.Builder()
            .add("client_id", CLIENT_ID)
            .add("grant_type", "refresh_token")
            .add("refresh_token", refreshToken)
            .add("scope", SCOPE)
            .build()
        val req = Request.Builder()
            .url("https://login.microsoftonline.com/consumers/oauth2/v2.0/token")
            .header("Origin", "https://www.xbox.com")
            .post(body)
            .build()
        val accessToken = runCatching {
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val json = JSONObject(resp.body?.string().orEmpty())
                val newRefresh = json.optString("refresh_token", "")
                if (newRefresh.isNotBlank()) {
                    prefs.edit().putString(KEY_REFRESH_TOKEN, newRefresh).apply()
                }
                json.optString("access_token", null)
            }
        }.getOrNull()
        if (accessToken.isNullOrBlank()) {
            com.openxcloud.diagnostics.Diagnostics.event("gamertag lookup: no access token")
            return@withContext null
        }
        val (userToken, userHash) = xblUserToken(accessToken)
        fetchProfile(userToken, userHash)
        com.openxcloud.diagnostics.Diagnostics.event("profile lookup: ${gamertag() ?: "failed"}")
        gamertag()
    }

    /** Xbox Live user authenticate: the token and its user hash (uhs). */
    private fun xblUserToken(msaAccessToken: String): Pair<String, String> {
        val payload = JSONObject().apply {
            put("Properties", JSONObject().apply {
                put("AuthMethod", "RPS")
                put("RpsTicket", "d=$msaAccessToken")
                put("SiteName", "user.auth.xboxlive.com")
            })
            put("RelyingParty", "http://auth.xboxlive.com")
            put("TokenType", "JWT")
        }
        val req = Request.Builder()
            .url("https://user.auth.xboxlive.com/user/authenticate")
            .header("x-xbl-contract-version", "1")
            .header("Origin", "https://www.xbox.com")
            .header("Referer", "https://www.xbox.com/")
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return http.newCall(req).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) throw IOException("XBL auth failed (${resp.code}): $txt")
            val json = JSONObject(txt)
            val token = json.getString("Token")
            val hash = json.optJSONObject("DisplayClaims")
                ?.optJSONArray("xui")
                ?.optJSONObject(0)
                ?.optString("uhs", "")
                .orEmpty()
            token to hash
        }
    }

    private fun exchangeAccessTokenForXCloud(msaAccessToken: String): XCloudSessionAuth {
        // 1. Xbox Live User Authenticate
        val xblPayload = JSONObject().apply {
            put("Properties", JSONObject().apply {
                put("AuthMethod", "RPS")
                put("RpsTicket", "d=$msaAccessToken")
                put("SiteName", "user.auth.xboxlive.com")
            })
            put("RelyingParty", "http://auth.xboxlive.com")
            put("TokenType", "JWT")
        }
        val xblReq = Request.Builder()
            .url("https://user.auth.xboxlive.com/user/authenticate")
            .header("x-xbl-contract-version", "1")
            .header("Origin", "https://www.xbox.com")
            .header("Referer", "https://www.xbox.com/")
            .post(xblPayload.toString().toRequestBody(JSON_MEDIA))
            .build()
        val xbl = http.newCall(xblReq).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) throw IOException("XBL auth failed (${resp.code}): $txt")
            JSONObject(txt)
        }
        val userToken = xbl.getString("Token")
        val userHash = xbl.optJSONObject("DisplayClaims")
            ?.optJSONArray("xui")
            ?.optJSONObject(0)
            ?.optString("uhs", "")
            .orEmpty()
        if (userHash.isNotBlank()) {
            com.openxcloud.diagnostics.Diagnostics.event("XBL user authenticated")
            fetchProfile(userToken, userHash)
            com.openxcloud.diagnostics.Diagnostics.event("profile resolved: ${gamertag() ?: "failed"}")
        }

        // 2. XSTS Authorize for GSSV
        val xstsPayload = JSONObject().apply {
            put("Properties", JSONObject().apply {
                put("SandboxId", "RETAIL")
                put("UserTokens", JSONArray().put(userToken))
            })
            put("RelyingParty", "http://gssv.xboxlive.com/")
            put("TokenType", "JWT")
        }
        val xstsReq = Request.Builder()
            .url("https://xsts.auth.xboxlive.com/xsts/authorize")
            .header("x-xbl-contract-version", "1")
            .header("Origin", "https://www.xbox.com")
            .header("Referer", "https://www.xbox.com/")
            .post(xstsPayload.toString().toRequestBody(JSON_MEDIA))
            .build()
        val gssvXstsToken = http.newCall(xstsReq).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) throw IOException("XSTS GSSV auth failed (${resp.code}): $txt")
            JSONObject(txt).getString("Token")
        }

        // 3. Exchange for xCloud GSSV token (try xgpuweb first, fallback to xgpuwebf2p)
        return try {
            requestGsToken(gssvXstsToken, "xgpuweb")
        } catch (e: IOException) {
            Log.w(TAG, "xgpuweb failed (${e.message}), trying xgpuwebf2p")
            requestGsToken(gssvXstsToken, "xgpuwebf2p")
        }
    }

    /**
     * The gamertag is the one account fact the GSSV token does not carry, and the profile endpoint
     * accepts the same Xbox Live user token we just minted.
     */
    /**
     * The account's own profile: its gamertag and the gamerpic Xbox serves for it.
     *
     * The picture URL is what the Xbox apps use, and the service is fussy about how the request is
     * shaped, so it is tried a few ways and the answer is always written to the diagnostics.
     */
    fun fetchProfile(userToken: String, userHash: String) {
        // The profile service wants a token minted for xboxlive.com itself; the user token is only
        // accepted for auth.xboxlive.com. This is the one the Xbox apps use.
        val xsts = runCatching { xstsForXboxLive(userToken) }.getOrNull()
        if (xsts != null) {
            val body = runCatching {
                requestProfile(
                    "https://profile.xboxlive.com/users/me/profile/settings?settings=Gamertag,GameDisplayPicRaw",
                    xsts.first,
                    xsts.second,
                    "3",
                )
            }.getOrNull()
            if (body != null) {
                val (tag, pic) = parseProfile(body)
                prefs.edit().apply {
                    if (tag.isNotBlank()) putString(KEY_GAMERTAG, tag)
                    if (pic.isNotBlank()) putString(KEY_GAMERPIC, pic)
                }.apply()
                com.openxcloud.diagnostics.Diagnostics.event(
                    "profile ok (xsts) pic=" + if (pic.isBlank()) "none" else pic.take(70),
                )
                if (pic.isNotBlank()) return
                com.openxcloud.diagnostics.Diagnostics.event("profile body: " + body.take(400))
            }
        }
        val attempts = listOf(
            "https://profile.xboxlive.com/users/me/profile/settings" +
                "?settings=Gamertag,GameDisplayPicRaw" to "2",
            "https://profile.xboxlive.com/users/me/profile/settings" +
                "?settings=Gamertag,GameDisplayPicRaw" to "3",
            "https://profile.xboxlive.com/users/me/profile/settings" +
                "?settings=GameDisplayPicRaw" to "2",
        )
        for ((url, contract) in attempts) {
            val body = runCatching { requestProfile(url, userToken, userHash, contract) }.getOrNull()
            if (body == null) {
                com.openxcloud.diagnostics.Diagnostics.event("profile: contract $contract failed")
                continue
            }
            val profile = parseProfile(body)
            val tag = profile.first
            val pic = profile.second
            prefs.edit().apply {
                if (tag.isNotBlank()) putString(KEY_GAMERTAG, tag)
                if (pic.isNotBlank()) putString(KEY_GAMERPIC, pic)
            }.apply()
            com.openxcloud.diagnostics.Diagnostics.event(
                "profile ok (contract $contract) pic=" + if (pic.isBlank()) "none" else pic.take(70),
            )
            if (pic.isNotBlank()) return
            com.openxcloud.diagnostics.Diagnostics.event("profile body: " + body.take(400))
        }
    }

    /** XSTS token for xboxlive.com: what the profile, people and presence services accept. */
    private fun xstsForXboxLive(userToken: String): Pair<String, String> {
        val payload = JSONObject().apply {
            put("Properties", JSONObject().apply {
                put("SandboxId", "RETAIL")
                put("UserTokens", JSONArray().put(userToken))
            })
            put("RelyingParty", "http://xboxlive.com")
            put("TokenType", "JWT")
        }
        val req = Request.Builder()
            .url("https://xsts.auth.xboxlive.com/xsts/authorize")
            .header("x-xbl-contract-version", "1")
            .header("Origin", "https://www.xbox.com")
            .header("Referer", "https://www.xbox.com/")
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return http.newCall(req).execute().use { resp ->
            val txt = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                com.openxcloud.diagnostics.Diagnostics.event("xsts xboxlive failed ${resp.code}")
                throw IOException("XSTS for xboxlive failed (${resp.code})")
            }
            val json = JSONObject(txt)
            val hash = json.optJSONObject("DisplayClaims")
                ?.optJSONArray("xui")
                ?.optJSONObject(0)
                ?.optString("uhs", "")
                .orEmpty()
            json.getString("Token") to hash
        }
    }

    private fun requestProfile(url: String, userToken: String, userHash: String, contract: String): String? {
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "XBL3.0 x=$userHash;$userToken")
            .header("x-xbl-contract-version", contract)
            .header("Accept", "application/json")
            .header("User-Agent", "open-xCloud")
            .get()
            .build()
        return http.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                com.openxcloud.diagnostics.Diagnostics.event(
                    "profile http ${resp.code} (contract $contract)" + if (resp.code == 401) " " + text.take(160) else "",
                )
                return@use null
            }
            text.takeIf { it.isNotBlank() }
        }
    }

    private fun requestGsToken(xstsToken: String, offering: String): XCloudSessionAuth {
        val payload = JSONObject().apply {
            put("token", xstsToken)
            put("offeringId", offering)
        }
        val settings = SettingsStore(context)
        val chosen = settings.signInCountry
        if (chosen != SignInCountry.OFF) {
            val (auth, refusal) = loginAs(chosen, offering, payload)
            if (auth != null) return auth
            return retryServedCountries(offering, payload, chosen, refusal, settings)
                ?: throw (refusal ?: IOException("GSSV $offering login failed"))
        }
        val (auth, refusal) = loginAs(SignInCountry.OFF, offering, payload)
        if (auth != null) return auth
        // A country the service does not serve is refused outright, and the account cannot sign in
        // at all until the request is sent from one that is served: the served ones are tried in
        // turn, and the first that answers is remembered for the next sign-in.
        return retryServedCountries(offering, payload, SignInCountry.OFF, refusal, settings)
            ?: throw (refusal ?: IOException("GSSV $offering login failed"))
    }

    private fun retryServedCountries(
        offering: String,
        payload: JSONObject,
        skip: SignInCountry,
        refusal: Exception?,
        settings: SettingsStore,
    ): XCloudSessionAuth? {
        if (!refusal?.message.orEmpty().contains("refused")) return null
        for (country in SignInCountry.entries) {
            if (country == SignInCountry.OFF || country == skip) continue
            val (auth, _) = loginAs(country, offering, payload)
            if (auth != null) {
                settings.signInCountry = country
                Diagnostics.event("sign-in country set to ${country.name.lowercase()} after a refusal")
                return auth
            }
        }
        return null
    }

    /**
     * One sign-in attempt sent as [country]. The service decides from the address the request
     * arrives from, so an account in a country it does not serve has to be sent as one that is
     * served; the host is only a fallback for a cluster that turns the request away, and the
     * global host is the one the web client itself uses.
     *
     * Returns the session, or the refusal that would explain a failure to the caller.
     */
    private fun loginAs(
        country: SignInCountry,
        offering: String,
        payload: JSONObject,
    ): Pair<XCloudSessionAuth?, IOException?> {
        val preferred = SettingsStore(context).serverRegion.trim().lowercase()
        val hosts = buildList {
            add("$offering.gssv-play-prod.xboxlive.com")
            if (preferred.isNotEmpty()) add("$preferred.core.gssv-play-prod.xboxlive.com")
        }
        var refusal: IOException? = null
        for (host in hosts) {
            val req = Request.Builder()
                .url("https://$host/v2/login/user")
                .header("x-gssv-client", "XboxComBrowser")
                .header("Origin", "https://www.xbox.com")
                .header("Referer", "https://www.xbox.com/")
                .header("Cache-Control", "no-store, must-revalidate, no-cache")
                .apply { country.ip?.let { header("X-Forwarded-For", it) } }
                .post(payload.toString().toRequestBody(JSON_MEDIA))
                .build()
            try {
                val body = http.newCall(req).execute().use { it.body?.string().orEmpty() }
                val auth = parseGsToken(host, offering, body)
                Diagnostics.event("gssv login at $host as ${country.name.lowercase()}")
                return saveSession(auth) to null
            } catch (error: Exception) {
                val asIo = error as? IOException ?: IOException(error.message.orEmpty(), error)
                refusal = asIo
                Diagnostics.event(
                    "gssv login $host as ${country.name.lowercase()} failed: " +
                        (asIo.message ?: "no reason given"),
                )
            }
        }
        return null to refusal
    }

    private fun parseGsToken(host: String, offering: String, body: String): XCloudSessionAuth {
        if (body.isBlank()) throw IOException("GSSV login at $host returned nothing")
        val json = JSONObject(body)
        // A refusal carries no token but says why, and that reason is the whole diagnosis: it is
        // what tells a blocked country apart from a bad token or a service fault.
        val gsToken = json.optString("gsToken", "")
        if (gsToken.isBlank()) {
            val reason = runCatching {
                json.optJSONObject("error")?.optString("message").orEmpty().ifBlank {
                    json.optString("message").ifBlank { body.take(300) }
                }
            }.getOrDefault("").replace(Regex("\\s+"), " ")
            throw IOException("GSSV login refused: $reason")
        }
        val durationSec = json.optLong("durationInSeconds", 3600L)
        val regions = mutableListOf<CloudRegion>()
        val regionsArr = json.optJSONObject("offeringSettings")?.optJSONArray("regions")
        if (regionsArr != null) {
            for (i in 0 until regionsArr.length()) {
                val r = regionsArr.getJSONObject(i)
                val baseUri = r.optString("baseUri", "").removePrefix("https://").trimEnd('/')
                if (baseUri.isNotBlank()) {
                    regions.add(
                        CloudRegion(
                            name = r.optString("name", baseUri),
                            baseUri = baseUri,
                            isDefault = r.optBoolean("isDefault", false),
                        ),
                    )
                }
            }
        }
        val savedHost = getPreferredRegionHost()
        val chosenHost = regions.firstOrNull { it.baseUri == savedHost }?.baseUri
            ?: regions.firstOrNull { it.isDefault }?.baseUri
            ?: regions.firstOrNull()?.baseUri
            ?: "$offering.gssv-play-prod.xboxlive.com"
        return XCloudSessionAuth(
            gsToken = gsToken,
            host = chosenHost,
            regions = regions,
            expiresAtMs = System.currentTimeMillis() + durationSec * 1000L,
        )
    }

}
