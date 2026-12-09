package app.venus.patches

import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Exact, inspected HBC98 functions. No eval, runtime hook, remote loader or settings dependency. */
internal object HbcPrivacy {
    const val ORIGINAL_SHA256 = "f4ff2c7d024b99648974d1275e04b0ab1a3b449e6448e1ccc982bdefc1f3fdab"
    data class Target(val id: Int, val name: String, val offset: Int, val size: Int,
                      val header: String, val sha256: String, val promise: Boolean, val expandedHeaderHash: String)
    private fun toHex(bytes: ByteArray): String {
        val hex = "0123456789abcdef"
        val out = CharArray(bytes.size * 2)
        for (i in 0 until bytes.size) {
            val v = bytes[i].toInt() and 255
            out[i * 2] = hex[v ushr 4]
            out[i * 2 + 1] = hex[v and 15]
        }
        return String(out)
    }
    fun digest(bytes: ByteArray, algorithm: String = "SHA-256") =
        toHex(MessageDigest.getInstance(algorithm).digest(bytes))
    fun hex(value: String): ByteArray {
        val len = value.length / 2
        val out = ByteArray(len)
        for (i in 0 until len) {
            val hi = Character.digit(value[i * 2], 16)
            val lo = Character.digit(value[i * 2 + 1], 16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
    fun verifyOriginal(bytes: ByteArray) {
        require(digest(bytes) == ORIGINAL_SHA256) {
            "Unsupported Discord JavaScript bundle; use the original 357.13 - Stable APKM"
        }
    }
    /** Same check, streamed: never holds the 55 MB bundle in memory on the patching device. */
    fun verifyOriginal(file: File) {
        require(streamDigest(file, "SHA-256", file.length()) == ORIGINAL_SHA256) {
            "Unsupported Discord JavaScript bundle; use the original 357.13 - Stable APKM"
        }
    }
    private fun streamDigest(file: File, algorithm: String, length: Long): String =
        toHex(streamDigestBytes(file, algorithm, length))
    private fun streamDigestBytes(file: File, algorithm: String, length: Long): ByteArray {
        val digest = MessageDigest.getInstance(algorithm)
        file.inputStream().use { input ->
            val buffer = ByteArray(1 shl 20)
            var left = length
            while (left > 0) {
                val read = input.read(buffer, 0, minOf(buffer.size.toLong(), left).toInt())
                if (read < 0) break
                digest.update(buffer, 0, read)
                left -= read
            }
        }
        return digest.digest()
    }

    // HBC98 opcodes (Hermes 250829098 BytecodeList.def) and the pinned bundle's string IDs.
    const val OP_NEW_OBJECT = 4; const val OP_GET_GLOBAL = 61; const val OP_GET_BY_ID = 69; const val OP_TRY_GET_BY_ID = 72
    const val OP_CALL1 = 108; const val OP_CALL2 = 110; const val OP_RET = 118
    const val OP_LOAD_PARAM = 137; const val OP_LOAD_CONST_STRING = 144; const val OP_LOAD_UNDEFINED = 147; const val OP_LOAD_FALSE = 150
    /** String table IDs of "Promise", "resolve" and "" in the pinned 357.13 bundle. */
    const val PROMISE_ID = 29; const val RESOLVE_ID = 202; const val EMPTY_STRING_ID = 255
    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    // GetGlobalObject r6; TryGetById r7,r6,cache0,Promise; GetById r8,r7,cache1,resolve; Call1 r6,r8,r7; Ret r6.
    // r6+ are GC-visible pointer-capable registers in all inspected Promise targets;
    // r0..r5 can be reserved number/non-pointer registers in Hermes V1.
    // Keep the Promise contract of track()/drain()/send(); do not return undefined to .then() callers.
    val resolvedPromise = bytes(OP_GET_GLOBAL, 6, OP_TRY_GET_BY_ID, 7, 6, 0, PROMISE_ID and 255, PROMISE_ID ushr 8,
        OP_GET_BY_ID, 8, 7, 1, RESOLVE_ID and 255, RESOLVE_ID ushr 8, OP_CALL1, 6, 8, 7, OP_RET, 6)
    // Match Sentry's own empty-envelope branch: Promise.resolve({}), not an undefined response.
    // NewObject is opcode 4. 1.3.6 and earlier wrote 9 (NewFastArray), which made the rest of the stub misdecode.
    val resolvedEmptyObject = bytes(OP_GET_GLOBAL, 6, OP_TRY_GET_BY_ID, 7, 6, 0, PROMISE_ID and 255, PROMISE_ID ushr 8,
        OP_GET_BY_ID, 8, 7, 1, RESOLVE_ID and 255, RESOLVE_ID ushr 8, OP_NEW_OBJECT, 9, OP_CALL2, 6, 8, 7, 9, OP_RET, 6)
    val returnFalse = bytes(OP_LOAD_FALSE, 6, OP_RET, 6)
    val returnEmptyObject = bytes(OP_NEW_OBJECT, 6, OP_RET, 6)
    val returnEmptyString = bytes(OP_LOAD_CONST_STRING, 6, EMPTY_STRING_ID and 255, EMPTY_STRING_ID ushr 8, OP_RET, 6)
    // LoadConstUndefined r6; LoadParam r7, 2; Call1 r6, r7, r6; Ret r6 (invokes callback parameter directly).
    val callParam2 = bytes(OP_LOAD_UNDEFINED, 6, OP_LOAD_PARAM, 7, 2, OP_CALL1, 6, 7, 6, OP_RET, 6)
    val returnUndefined = bytes(OP_LOAD_UNDEFINED, 6, OP_RET, 6) // LoadConstUndefined r6; Ret r6.
    private val falseTargets = setOf("shouldCollectMetrics", "isTracing", "shouldRun", "isZoomedExperimentEnabled",
        "isJankScreenReportingEnabled", "isNavigationTTIEnabled", "recordComponentSpan",
        "isClickstreamEnabled", "clickstreamExperimentEnabled")
    private val emptyObjectTargets = setOf("expandEventProperties", "getLocation", "getReadyPayloadByteSizeAnalytics")
    private val emptyStringTargets = setOf("captureException", "captureCrash")
    fun stub(target: Target) = when {
        target.name in falseTargets -> returnFalse
        target.name in emptyObjectTargets -> returnEmptyObject
        target.name in emptyStringTargets -> returnEmptyString
        target.name == "timeRequire" -> callParam2
        !target.promise -> when (target.name) {
            "startRecordingAnalyticsEvents" -> bytes(OP_LOAD_UNDEFINED, 1, OP_RET, 1)
            "trackCrash" -> bytes(OP_LOAD_UNDEFINED, 8, OP_RET, 8)
            "recordLateComponentLayout" -> bytes(OP_LOAD_FALSE, 7, OP_RET, 7)
            else -> returnUndefined
        }
        target.name == "send" -> resolvedEmptyObject
        else -> resolvedPromise
    }
    // Hermes shares one body between functions with identical bytecode. Every target here owns its body:
    // trackAppUIViewed2 shared createThread_'s (forum posts, #93), trackHeartbeat shared poll-vote and
    // stage-join code, and the module-2 Set.add and Date.now() closures shared other modules' helpers.
    val analytics = listOf(
        Target(36181, "increment", 18761878, 94, "0c1015000080000000000020", "5ce32b36610c772d02e9ba16909c517564866805c577bd0a7966d544a4492dff", false, "e7b69379b490a7213a6e44902c16a288007f586cdcab383256666958b1c5ffe1"),
        Target(36182, "distribution", 18761972, 112, "341015000080000000000020", "1227a4e26aa6da3cebd96b486dca6c57ff836de8ffc9f12b106daa38120f2b2f", false, "112ddcff8717217a323ce72cd6dc03d4d2bb8b015b8aa2e9b8139ccbfb833a78"),
        Target(36183, "_flush", 18762084, 181, "5c1015000080000000000020", "ab8898abaa05c967085948ee457c3a2d9ec2629ae1284b00a393511b6ec7dc84", false, "0ca84dbd0bb8d9e6a691669c2e28d5fd7caec5eb7d8398d8b98c340c5acb4a82"),
        Target(25804, "track", 17530269, 286, "9d7d0b071ec13910170e0006", "6cd6b46a4f2d4ebc83f49795c6f9184ccc6de82f3889f53b5194f2041b1ea329", true, ""),
        Target(81770, "track", 27478074, 539, "3a48a3071bc279201d0e0006", "25c41d74ed17618c6372b6afc5b4ad18c5b4a18f428ad41114279b9b6585518e", true, ""),
        Target(81774, "drainEventsQueue", 27478765, 248, "bc132e000080000000000020", "39781db6ce349957fec56295bdf6e7192f8e9ab3c0a32c8ba2d2008c5bdbce95", true, "55a87b2d41e871fe7b9392d5d6c53d5049524b94ab973030e1018508f3557d1c"),
        Target(81775, "submitEventsImmediately", 27479013, 250, "e4132e000080000000000020", "7824ca8f23e85fbab7eaf7b97c5d01fea0385ce8373bd8446f5a0bc4c43ab426", true, "b15b90651e4f10029ca8443c89b5ca86a25a5ed8e7fc731300477d47604e2553"),
        Target(81776, "flushQueuedEvents", 27479263, 266, "0c142e000080000000000020", "2a2dc8972b1471fcf3873f5ebd5633feacb60400b00057222c9431fed652501a", true, "6f735e03a947670cf805674d9f66b2cbf01dcabf3937a2fde7b055872a35231d"),
        Target(81777, "sendTelemetryEvent", 27479529, 346, "34142e000080000000000020", "c6e673bd008462a8f9da83339cd0a7783ab8b3502a7333d502d154ce398dc730", true, "2978eb00d4de1c2ea334152be0df5d08f52172acbe9a3947f0de7148a818f34d"),
        Target(81773, "scheduleDrain", 27478613, 152, "94132e000080000000000020", "a7b154d131c8f308fa06cc2482e4b5bb5916c9773d1b88babbe99b00452605ba", false, "1e8a9af510146453c47c3911f8d82c2aaa4adde09bc18aff6beeeee29b895d66"),
        Target(25807, "startRecordingAnalyticsEvents", 17530591, 13, "786a0f000080000000000020", "645fedb3791434b0327d0906ba36e9092b6011627c08db439b28a0b7415f2037", false, "0f0e7a1e5f3c23933748fbeff9d63f0bfc155e1eeb0cc85a96759c015b359083"),
        Target(25739, "addBreadcrumb", 17528508, 84, "50600f000080000000000020", "149495f960a5ed98c9a04c38952e91d8217298d7b8870a10710cc4b1dd1575a9", false, "a365423173526c7830a60b040c9253182acb0953d46db77b94c9d2eba9766323"),
        Target(25740, "expandEventProperties", 17528592, 710, "78600f000080000000000020", "f17e2521e90723b1b2012228df75f844e64996170078b9cec3028a9e59b0fa75", false, "26ba2b1bcf8b5fdb65948094c7678c62429436df383d03afd3972182e4b8c8ab"),
        Target(25741, "debugLogEvent", 17529302, 79, "a0600f000080000000000020", "6e8cd02e0a80393fedf8aa363d2ce411b9d039102e8a3b80b4d6d3c3e9d70808", false, "49f119aaac6a0e6021c86e8c6acfc72c2a738c5e6b3121dd1a18a7f4fce5c203"),
        Target(25812, "trackNetworkAction", 17530698, 135, "406b0f000080000000000020", "012c76baa3756d07f4146db655d297393f591d7d9f766e3b157ad29b5006114b", false, "c723279936393593529a3c51ffda94aad98766963920053784fade387cd2148a"),
        Target(25815, "setCurrentImpression", 17530867, 52, "906b0f000080000000000020", "4df69f8bd2352302b85cfca9aeda2e6b120fb89d31c9bf7c8e4c5effd9f9eeb0", false, "533feae7a4c4801613ef99e833fa03caf07c7086d8529ddb3e8fd921230f69a7"),
        Target(25816, "cleanupImpression", 17530919, 52, "b86b0f000080000000000020", "1621ae3119d8c5df6e9ba990d6d9c969fd118f18b8a29fc6ebfc0cb6fbc10753", false, "edb8097e05f0b914cd17a709551c39e4733f022762b4bc4da99deff4b0425a43"),
        Target(25817, "setDebugTrackedData", 17530971, 59, "e06b0f000080000000000020", "46414222c06a593737da83f58c8f0d924043a314fb0113b6ef62ffa78678d0c9", false, "4324acadbb9633f3eaa34b80838db90c7d641dd49029dbeac5bc0a9f674d3622"),
        Target(25818, "getLocation", 17531030, 51, "086c0f000080000000000020", "d3184a44a80b54024da3834511ce7d09251d0003f0c6fbffb740f834d79b56f8", false, "40fde7518d3b4de90ee5332d6ebe7784f8de684a2c0fcc4ed6491bd1aa6e0360"),
        Target(39253, "_trackHeartbeat", 19151843, 61, "ccd816000080000000000020", "fdc6ea2b66bb8686b061c76af5b2cbb71eb62ccea59514d0615a4c3ecda5540c", false, "82c96fbac9602ded82dcfba7114114184602d6b3d47b67afb33e41fe0b10acad"),
        Target(45343, "isClickstreamEnabled", 19944758, 114, "d4531a000080000000000020", "4c1fdc6d4d3b1ad9daf1b251965d2339527979b26a110ff1514baa75082c759d", false, "b67e220cb61d21360ba8bdc4ea2c72967072b0b14273dce5bb8d52b76d7d8ef5"),
        Target(45346, "clickstreamExperimentEnabled", 19945267, 35, "5c541a000080000000000020", "79b930c375a3dee28644d5e65f17b032c03e7e6397adab1fa8955e546d5a8fae", false, "ed5cabced5651ae08dd5959874770f6c98e1b7cfc3cbc217a0279e5403a06727"),
        Target(37989, "trackImpression", 18975796, 397, "f01916000080000000000020", "6c50e79fcee902a120f81d29142d94aad560df96bbbd469bdd31f814d068e378", false, "1283ed1a728a1d5b42241651142a522597b75475f14a73dbaa4491c490c2f8e4"),
        Target(37990, "useTrackImpression", 18976193, 131, "181a16000080000000000020", "282c971afaa016406fc1ecb9a7cfdf223d0b2a7b0154f64a692c69c6c2184f40", false, "591a6a9bc4c1b98c7d370a5291ccfe4fcd9691ecd696e6a35f42d89ea8154034"),
        Target(37990, "useTrackImpression", 18976193, 131, "181a16000080000000000020", "282c971afaa016406fc1ecb9a7cfdf223d0b2a7b0154f64a692c69c6c2184f40", false, "591a6a9bc4c1b98c7d370a5291ccfe4fcd9691ecd696e6a35f42d89ea8154034"),
        Target(59870, "trackSearchOpened", 22721059, 206, "44aa22000080000000000020", "d27088f4f1314f6083355e412611b8e50b8119de42a6b670ea9d7543ba163331", false, "a1a6f1b39c7afb506185ff24d6327b5bc1b22fd6d42ecfd540e0392d52cbafe6"),
        Target(59871, "trackSearchStarted", 22721265, 322, "6caa22000080000000000020", "ea887a0f9ba6e1d0ad707efc7d6e9f9159f92b50d9df3a21c36690d73a460f50", false, "a37f81bca1d1912ebde3057f9ffd2e0ac8b6f14bdaa949e5c3e532ea9a1c63e6"),
        Target(59872, "trackSearchResultClicked", 22721587, 429, "94aa22000080000000000020", "bb54fc879484461296278a0a2f01172cbcca642434993c45dd26b401caf75c48", false, "749f1ea937a7edb04ce5414cec8a07f8d2845dfc27833755417b3b0f3809b1ad"),
        Target(59873, "trackSearchResultReturned", 22722016, 429, "bcaa22000080000000000020", "3bced0aaa2073e45d3f91eba0c5812a0f442ed707066bd46cacc041d74926fd2", false, "14d38e6d9b4b635d14cf28cde640f81f7a874028b2a14a648f7efd3851e66c44"),
        Target(59874, "trackSearchEmptyResult", 22722445, 300, "e4aa22000080000000000020", "3abaaabea57462b5ae1ea813981f22888eaea5f666086351943e8928ee2c7e5e", false, "fd26b1bbdc1c047c8135b47536fb514c88a3f4c55a49455dfd1fafcd7929bbdc"),
        Target(59875, "trackSearchEmptyMessageResult", 22722745, 300, "0cab22000080000000000020", "bd538c7bf65ce41527e23e61f96d5af69242c59d4c84a1ecfa3bc42772d4c75e", false, "9d9bb6709d8eb205218d2194d59259e05c3de6cbdcaeeb9ca9b5f9f56ae2af7b"),
        Target(59876, "trackSearchClosed", 22723045, 73, "34ab22000080000000000020", "08b6b80caaa4b541c82a9e986a326cf1155c860c5813cb84428a847405faf122", false, "0fe32748b485cad6b0606eba99baabd1856d2155e8d5d04f708d32119852d704"),
        Target(59877, "trackSearchIndexing", 22723118, 181, "5cab22000080000000000020", "bf0c28363b87cf81032b1d60427b0b431c1e2c77832948942de580563f90d3cd", false, "f1efd355c36493114021bca80197dcc75977811d371c1662310f11ca2593b6f3"),
        Target(59878, "trackSearchHistoryClicked", 22723299, 194, "84ab22000080000000000020", "b0278e602e81ba3e850efe55e90945e445f0e6166331da65fd80544ffbea19ee", false, "1964065c87d75265860c15cb787b75079f517863a42d7659fdee45ca194f7d53"),
        Target(59879, "trackSuggestedSearchClicked", 22723493, 176, "acab22000080000000000020", "4344981b5a11100a28a0267ec3f9307f244ad342afb4300a0b0585fcbea6e6d0", false, "4f93ab3b48e9b1f04c608f8b35b5472edad6da38dbbe58703684de1df4b140e1"),
        Target(59880, "trackSearchFilterAdd", 22723669, 298, "d4ab22000080000000000020", "ea2e43f303e2f8b5408ab5410164a01538c18502cb47ddc4ac9b62df79ff7aa6", false, "f39d4c41b8390e539df63e1d9d5d38546c25c0a6ee61e56c8e404152924a3d43"),
        Target(59881, "trackSearchFilterRemove", 22723967, 299, "fcab22000080000000000020", "73fb4e5a21ebf1c8a7adf62eb27ad7527d39d60ff8a954683641677862c1f9a5", false, "2a176548326325d59d6af52246cccefc047337ed786a252cfa5313570c6543d8"),
        Target(59882, "trackSearchTabSelected", 22724266, 161, "24ac22000080000000000020", "da489885260fc036ca95ab8959f62b4e1e876d930294134651d1a43034f274e0", false, "24cfd24e2dcf5e595577b670705bb9126eadb5d2273968b3f2e579ec09ad031b"),
        Target(64544, "logReadyPayloadReceived", 23781629, 509, "fc3225000080000000000020", "c875e4a224bfa13ad212054adedd6862d23b26f109a49f6059aee5ec9565b0e9", false, "ab56d376843765f9c084d9be280350f1e18f0f4665a963ac6b0853e4475c4706"),
        Target(64546, "getReadyPayloadByteSizeAnalytics", 23782239, 872, "5c3325000080000000000020", "2c3eca4ab39dfc835a7e67cd042cd68c65474385bb368a28609bb7406fbd78db", false, "18fbb9279681866ab899c0d3804e05c8e55ffcc56602993bf0ca89c1b7f0c661"),
        Target(64547, "logGatewayConnected", 23783111, 150, "843325000080000000000020", "c3b325a72819e75bc9ce763bf9bd2bc7b0991e05b265f4679ae79a4d058468bd", false, "eb361f9d2e1b319e1c779886dbfa17515f879cf7716205ae45920ba1528f0c07"),
        Target(64549, "logResumeAnalytics", 23783328, 318, "d43325000080000000000020", "6d223d9d85ca3a72f4d66ce02927259242ea303fab764b43491128a1e62baa29", false, "4894e4c2b98cf1a0bb9d50183b60915f581f92212f7e68f1de00774610066d3c"),
        Target(74722, "componentDidMount", 26142184, 405, "08dc2a000080000000000020", "681aa45fd11229ba331259365c9b7cfea0f8e68a9ab0ae11c2d8b327ea42ef23", false, "4b41eff0684b348925d7bb15f7271fc37dc897f0548a3b0b6d1e14ac38f747d2"),
        Target(74723, "componentDidUpdate", 26142589, 1499, "30dc2a000080000000000020", "bc14ada03d10de3d839c573d7f55d5ff31efbac6571be5b854c1e7c1fde9ad38", false, "86ce309e33bc41ee7caa0feeeae49e07e799950dcf2ef42856deca94691ee57c"),
        Target(74725, "_trackWithMetadata", 26144140, 163, "80dc2a000080000000000020", "037b98f45085fe532c01689125d00a6e322e30e29cc1aab38b9a207b2affd51f", false, "044d8916782f75c08e52cdb9e3866a39a2439b994452fcc82c4400c85ef3d262"),
        Target(76020, "_initialize", 26587087, 103, "78a32b000080000000000020", "97762e59d5bd39cbd2720882f14a0a4b4073a8b3f37e3ad6882e1e618908a582", false, "3c5a982b91c4f5c7cf1c2d4d8947b0ee0f95c118cf482b37933870aceea9f687"),
        Target(76022, "_trackStartSpeaking", 26587245, 236, "c8a32b000080000000000020", "2de7b7a1173b76fd262650b78a8ecd01938f0b581055b63f1acaf48d77d262d2", false, "40fd849b0c5577a633a56727b1366d51fe9ccee35059b8255f78dee8a0a1960e"),
        Target(76023, "_trackStartListening", 26587481, 235, "f0a32b000080000000000020", "85a1732ed998937e6f9e1e01063e3763d5889ceba16e389af91c02a2422bb106", false, "cc2ffa8ef85e8701af905eee516d44664840e26ee39dd94948aae59ed50518ac"),
    )
    val telemetry = listOf(
        Target(32817, "shouldCollectMetrics", 18294337, 86, "1c3813000080000000000020", "a6c9e548020b0b5cd3bc137d0435bd9f0999777503e59f869e43b5d9695aa725", false, "bb41dc2d6e397b2b03280b8d19431466c8826e4ec070c0d13631a6dbeabecb41"),
        Target(78017, "installWebsocketTelemetryHook", 27029609, 181, "f8d52c000080000000000020", "de00c3ba332ba5f87ba7851d5decc3bb9d68a19b39a6ba1ab9f0fcd9a70a9d73", false, "5a7b0efdb445c85f55f98c5041c6bde8a97f355a115d84d50ee4b967e2eb63c8"),
        Target(27891, "append", 17880013, 88, "287010000080000000000020", "6f610906d782a1bbeb20c28a19985789c1c531a8d73d81c4e6e5913f6f380881", false, "b05c1fadb9763a5a52a3a569c97eb66228c0ece485338bdc0684d38e6b24c7a4"),
        Target(27894, "append", 17880163, 52, "a07010000080000000000020", "732785cb15c019ec524df29aa02e18be4292e84a9c4bb068f369732f7b7dbd75", false, "add0cc245309896650d2e0f09405a249c9644a2f68efce705f61ce37f5beae14"),
        Target(20687, "isTracing", 16824491, 79, "88a70c000080000000000020", "6756b9bfb7afa9d2b48f157c80bf746802de7e311256b24d201e0690e99acc47", false, "4c76a0355b7ad37758834870bd166675353889bfc21d1fc2b78530c7847cef92"),
        Target(25656, "_initialize", 17520426, 183, "b0520f000080000000000020", "164bf753e0f452fa44f116cc771831cb54c88caddc20650875728467d21ebb56", false, "051868153156bf81ed4e583d9a7f456971b10980458cac162b4df550a3f5c5a1"),
        Target(27869, "shouldRun", 17878936, 34, "e06c10000080000000000020", "06136f20846950ebcbec7fd85e36c654e7c4eb85350261bd771a625b202f8c66", false, "fb7a5436e2091a61a4be92967d5f2e22da58bf1b6dc673ede00f151f82055b6b"),
        Target(27874, "isZoomedExperimentEnabled", 17879053, 35, "a86d10000080000000000020", "8e485226fcdd90af47c79ccb8f707585b0ae8ef2579fb63c9a79ab396458cb1e", false, "47da4da2553ac729f88a64c6c161ae5bfc70d779648da45dbd3870b24f62584e"),
        Target(27880, "start", 17879314, 102, "12d1100366c035080f050105", "427d8c2eee8a67add5bd2d1ed398dd6d3a93248e1e22c91154bf0036a507231b", false, ""),
        Target(27886, "_kick", 17879711, 117, "606f10000080000000000020", "dbde488d96285951ad5c9343ad1a9418dc32fcf42baa6519f39199172569f24f", true, "35f488bc05364de840db0ba8e13e69b03dbd43ca937917915c87329088f37a79"),
        Target(45872, "_trackAppUIViewed", 20028021, 61, "8ca41a000080000000000020", "d9723256511c42ba68aa24215d67dac6cecbde636c17d1cfb84905818d4754c4", false, "87d466ce51aa02aec36b3a81221e7b1ae65a104886f5653e0c26b8b004939838"),
        Target(45876, "trackAppOpened", 20028265, 184, "3ca51a000080000000000020", "ab21ffba3add8b41b1b01fdb238f726503c8b7ee9599d6fad97504cd7b5c3d54", false, "b76942f9f6363613d47fe7b31120ec9ae649cd60669909b0eb81ceb93545c4b2"),
        Target(45877, "trackAppUIViewed", 20028449, 106, "64a51a000080000000000020", "cf054699442eb3a1e7d30945f0346567ef967d04ad1b64cdcfc57a63b8e547a2", false, "5f29c63d5fc81b7cebf8b9f40cdaa7a9e90c017870acff5612ccfe8487e3a86e"),
        Target(45879, "trackAppLaunchCompleted", 20028555, 120, "b4a51a000080000000000020", "e1f67ba2914306a800685801483e5027b6403a15961a5293b7891caf717e4fb3", false, "3d2223936d2748ec8340d7b3950253d85a887f7a0ca6174022efe7cbc8a71984"),
        Target(46021, "timeRequire", 20040283, 274, "c4ba1a000080000000000020", "77a6c98606c3d070d2bdb50ce762182ca8f30ba3c70cfe5149afe07923585af6", false, "953aa034a776a5330d4bd36712541f8ab0fba306a719cdb62b7cde21ee83912a"),
        Target(46760, "ttiRecorded", 20114745, 51, "182f1b000080000000000020", "a678eaa34bf28badfda28007597dc4b4760190e9770f9c0428183ab43c4a33c3", false, "91a20fa15783c9d2349ff25b7abdb71e2bc4d7426cdbd71a78e833059ab9ff37"),
        Target(46764, "trackAndroidArtProfileSnapshot", 20114972, 43, "b82f1b000080000000000020", "d930eb5e5ba81d36f3cfa7d5855050ece54789940e23683f40306d19bcd27554", false, "9da3033255573bcc2328ec8b05c6931a04eb1a42e7f47d0c28172d467856a7eb"),
        Target(67684, "_initialize", 24302001, 30, "58d326000080000000000020", "a21506165c094015ea0c99cd2ea0faeba4f74cebbbc3727e47098408090a2aaf", false, "216526e0ebd6ef951800e5e9950127db8f3c1564607de46ecd618cc0c8173c68"),
        Target(71699, "isJankScreenReportingEnabled", 25195191, 140, "a02a29000080000000000020", "39b33f3313271a518c0e19da77548448c21f3352af4c38b386544664f5854c57", false, "5dd06e18ae8f5a691ff3a78ecf7118ef55594847f269f4469715d45602f83d73"),
        Target(73148, "isNavigationTTIEnabled", 25648558, 76, "50e929000080000000000020", "88400712de4447ae95ee87a180b033c0f41886bdada71bceb8ce5701a589eb4b", false, "16733c269e5b344e31ba8f15cacafc911a25332733d784a78bc79bd1e0187e21"),
        Target(58591, "beginNavigation", 22384311, 352, "9cea21000080000000000020", "b2777acb810c0423e02fa329b45475e30d37b5e95a8cb24db2a158548a3c9e78", false, "cbfad78ad1ba00cc1a9ef2766df67af72d8dc5ed0620053941a979a6c89a8633"),
        Target(58592, "recordComponentSpan", 22384663, 486, "c4ea21000080000000000020", "8b3ece735a7f0dd00893ca24c23908d1f289730df659904a95bfeeefc0bc4ee6", false, "a166a7b84e8feb2732e8d07896a5b7b2bd11864426c36ec31cc57303bfe03fa5"),
        Target(58600, "recordLateComponentLayout", 22385907, 246, "04ec21000080000000000020", "a5c165863c9b60e81fa10df5be74138207f767c862f32f594a55c1c60570f7bc", false, "2caf0c37725dadd5d35a97d5bbc5c886471f68a372e6cb0dccc1494f21af577a"),
        Target(58604, "flush", 22386518, 236, "a4ec21000080000000000020", "82f841b1c2f67aee993073a1e535523bb629b517e6f135f3f488f4d97f5d4976", false, "1eae1d3c519d0e39c5938c06375d058d013c41693535d3705c3635fb7ce36151"),
        Target(75825, "trackHttpRequest", 26574359, 220, "40852b000080000000000020", "0fd4e89cf5e5a8ff8058443296907fcb7a96dd7e98a1a7e0e54c6df4b276a54f", false, "8ef7e968ed2c2e62ceeefeb5a2b444579f43e2e6600dacbb4785ef58c8f643d7"),
        Target(76304, "_initialize", 26625441, 71, "7cd02b000080000000000020", "6db506f1560c610ebd543f211f811a1e3fc747c61b363ad19ca07121f5954080", false, "f7157627774027ea4df3f778bba7557ed5c53a9ab777456a04ef12788871ce5c"),
        Target(76307, "deliverPendingSessions", 26625660, 121, "f4d02b000080000000000020", "695f88d6740218dbadd9695876d2d8765ce5f74bae420a2682f426dc83873007", false, "c7d490c2e5172022b86942edb6079e0a20aed661074b2fda03e33da29c1685c0"),
        Target(76309, "attach", 26625801, 120, "44d12b000080000000000020", "09e7b83849cf0ffc3f4daeaf3718f86b03212d41d7bbcdff0ea3b6b051a93f67", false, "47bd89c7c61c0659d355685239db14403de20e94a7ac77acb7905435d7d76d0c"),
        Target(76310, "handleDispatch", 26625921, 192, "6cd12b000080000000000020", "99d9d941f750a0bb73e0ba13508886c9632e9197a0a74c277f075fd6ca2c0673", false, "0da33ef5cb260f3e946f1aeffdbde0de7d7f94dcae3fd24edc513e795047f3fd"),
        Target(76311, "handleStateSettled", 26626113, 188, "94d12b000080000000000020", "83bfef5ae948d7b58114b7f507583978023a37406180f36ed82db22d866b26d1", false, "347d70c0103a8f9973b84341998565ba8217724d2c53ee8990ea7f21fe7554fa"),
        Target(76317, "handleAppStateUpdate", 26627228, 119, "84d22b000080000000000020", "bda52d4a56493d6cfdcee3e65254fe1e92d023d9c7bbc0ea01f312fefe289afb", false, "1a51de54df75b3526d2f31895e274d3a705fb78189de12048c7a685652c4135e"),
        Target(76318, "handleConnectionOpenSupplemental", 26627347, 37, "acd22b000080000000000020", "9c9db87c7f021e07d630ab3aac3ec01d208113ddf81d775b7f3bbec13547da2b", false, "8d2897e765a0458641ba873f0ac7eab55cdc554eacf874f7de59673f19393c49"),
        Target(76319, "scheduleReport", 26627384, 69, "d4d22b000080000000000020", "33a380d69a5cf610526455c4a48419be590149c1fc923792ff4902f761999447", false, "84774b131cded4674737ffd4fea3418f4b4e9aecca1be121fb15ab121b749f54"),
        Target(76320, "sendReport", 26627453, 211, "fcd22b000080000000000020", "90c3be151d2236109308a431c23e4327eb64660abd2c9d7c18e69b59f953ddd4", false, "1eadb1ddd86cebbd2b1bfc0b539b521e91048bb48c5cb45f817013c013775f3f"),
        Target(77928, "handleChannelSelect", 27009106, 337, "54c72c000080000000000020", "1aa2f2486aded7bd3ed9b04e6c2491b124c6aa15725ca405b057e0c03ef16cf7", false, "1e4a5207cdefc661098e620fd9ce91b5f57f021ecfa8f558ff2f4de17976619e"),
        Target(78057, "flushDelayLogs", 27036039, 162, "74dc2c000080000000000020", "f6bba426a3d49b3d6dc4b53e37962db84d9ffe8e2474d5674130dad15db86023", false, "a9ba9b8367b1bd084f9f97a378d5e01ee43bdc8fdda2c8a7d1a57eb517cf46a9"),
        Target(78058, "onTimersDelayCallback", 27036201, 245, "9cdc2c000080000000000020", "227d71a175f7d1121577f82c15ce04b88374c7d221858686e24cf432bbca709e", false, "de4c575a2ee779737085b4ba177308972045f3b2128eddc2a366dc767f9c19fd"),
        Target(78059, "setupLibdiscoreTimersMonitor", 27036446, 39, "c4dc2c000080000000000020", "a899101794b71cb00e560c7e1ba66c1fb2c11fd20c38fdc07870b58780acfa59", false, "f017b4ad7ba58198fc17eca6c4e2c5514cbda1b65885653dfddc5b92ecf50075"),
    )
    val crash = listOf(
        Target(80287, "send", 27303252, 179, "f8a72d000080000000000020", "8f4b708d51048a1cd956e1529350f5fd2042906ea9e2fecf9df2fe5491fc9cf2", true, "fa193fba6cbca49e5953e242cd847c25f9bc96d04b311240e89eda864f4dc720"),
        Target(25653, "initSentry", 17520131, 73, "38520f000080000000000020", "878bf2a44caa73ae182bbddbed5c06492d7afb05a6c3eebbb0fb7d638948153d", false, "c644c017ed068fbeeaa8f21baf68fa9f5f7f2e212d52d285829707e0bba893d3"),
        Target(22789, "addSentryBreadcrumb", 17106668, 96, "04d50d000080000000000020", "88fcf1d0e11ec76077c4a0b0afa1fa7193444e0919455f91cbc95c3c0fbe9b9f", false, "fb073b6ae50a7cc9b01194f97360bcc2dce9eca3e5aa75ba43557e18c4421d31"),
        Target(25633, "setUser", 17516773, 104, "084f0f000080000000000020", "f5da2017d589f4014b166a05e7bf4ece12453bba396098d00d773a103661536b", false, "9c73b29fe7e01c249dcf4e7979a145b723f3665dc4592cbf244e25ef50886e25"),
        Target(25634, "clearUser", 17516877, 78, "304f0f000080000000000020", "917aa59276d3770a95e88f101bb0372b5b6c9f4d062f357e0d07d175f86f87eb", false, "407b4fc45b1560fb5c59e3057735a4cb883834d848f9fe89f06bfe621c8eae5c"),
        Target(25635, "setTags", 17516955, 48, "584f0f000080000000000020", "23bffa1e3d02042e54958f0aab6b4d11c8a36175d02ff8291929e08581aeed16", false, "8645ae05dc3860ced6de2665c503f3feefe65e721a329589064ae5d4bd7308e8"),
        Target(25636, "setExtra", 17517003, 48, "804f0f000080000000000020", "281d9633569a7df1b7cb3a09afa90147fb365563afa948e85effc27432761772", false, "c3a2d28fee760308dc67c8836c1d762ac73bdb004a6813a6fbb384e0c0880bbf"),
        Target(25637, "captureException", 17517051, 87, "a84f0f000080000000000020", "9441d92e772f192d8ab97988361e31e7dd99c0647c966abed1b5c2dfce14f029", false, "c682176db3dcd2edc8b65c2743a91dbe05ed684830b3c2af581da31e6a8648fb"),
        Target(25638, "captureCrash", 17517138, 161, "d04f0f000080000000000020", "04749dde2655ff502ef4750ff2d44fd54e4bd778e34f963caa89672564edf82b", false, "694cdabe0536152c2bd0573418488ba146090397396d222fe5fc3936bff40d7f"),
        Target(25639, "captureMessage", 17517299, 90, "f84f0f000080000000000020", "add0d0e9eba380da7bd090cc24c86269bf58ffe1172060f158b41a961e04526e", false, "0861829ba1cb2c7e55e2cb163a0fdc0f7176aee1b0db46429317066c6969e224"),
        Target(25640, "addFeatureFlag", 17517389, 106, "20500f000080000000000020", "2ebc62d1b72ac618845d9da5adc258379188519b6bddc338e443f34f958adc6f", false, "1840f724dfb749715b34d10810dda3bf5809f00c7ec76ebaefe13e637368b7c8"),
        Target(25641, "addBreadcrumb", 17517495, 54, "48500f000080000000000020", "ac798750260427d9a065711824984b87568d3fd1d1b313e594df3d0b56a4ae1d", false, "486310be024f77f179765a4985981a5f665126b29f8b0ba023072a5bd6718be3"),
        Target(25647, "getLastCrashReport", 17517796, 35, "48510f000080000000000020", "7f071a8952f73ad0a7e4aeaa4b0a437fcd29584475a08876cdf38721535014c8", true, "382e92d46aa15d16348495992ae072877c628c75f715da30d7d60e3e1ded7f77"),
        Target(25652, "trackCrash", 17518861, 1270, "10520f000080000000000020", "db34ef3b6ae1c2cc7cf0ab460c2d9fb4bfa9dde37a1fd77dcf29595595176037", false, "2f6010419c4460f1922e7f169a4f4e3cccd8138ca60a23f21a9d24d55751ee43"),
        Target(78060, "init", 27036485, 23, "ecdc2c000080000000000020", "5d077ffca1ef62a2c6eb5033144ee91c6dace16942d54b2d9e2629b8ebf234d5", false, "1b2449d3ca75b80edde8cc3fcba42df0a4504c169e328a0dda7d945485342066"),
    )

    fun rewrite(bytes: ByteArray, targets: List<Target>): ByteArray {
        require(bytes.size >= 148) { "Truncated Hermes asset" }
        val header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        require(header.getInt(8) == 98 && header.getInt(32) == bytes.size) { "Invalid HBC98 file header" }
        val inputFooter = MessageDigest.getInstance("SHA-1").apply { update(bytes, 0, bytes.size - 20) }.digest()
        require(inputFooter.contentEquals(bytes.copyOfRange(bytes.size - 20, bytes.size))) { "Invalid HBC footer" }
        // Validate all targets before changing anything; allow previously selected *other* privacy groups.
        for (target in targets) {
            require(bytes.copyOfRange(128 + target.id * 12, 140 + target.id * 12)
                .contentEquals(hex(target.header))) { "HBC header changed: ${target.name} #${target.id}" }
            if (target.expandedHeaderHash.isNotEmpty()) {
                val small = 128 + target.id * 12
                val expanded = (((header.getInt(small + 4) ushr 14) and 255) shl 24) or (header.getInt(small) and 0x1ffffff)
                require(digest(bytes.copyOfRange(expanded, expanded + 40)) == target.expandedHeaderHash) {
                    "HBC expanded header changed: ${target.name} #${target.id}"
                }
            }
            require(digest(bytes.copyOfRange(target.offset, target.offset + target.size)) == target.sha256) {
                "HBC body changed: ${target.name} #${target.id}"
            }
        }
        val result = bytes.copyOf()
        for (target in targets) {
            val stub = stub(target)
            require(stub.size <= target.size)
            // Unreachable (opcode 0) padding removes the old body and leaves valid instruction boundaries.
            result.fill(0, target.offset, target.offset + target.size)
            stub.copyInto(result, target.offset)
        }
        // Same length/tables/debug maps; only selected function bodies and the mandatory footer change.
        val footer = MessageDigest.getInstance("SHA-1").apply { update(result, 0, result.size - 20) }.digest()
        footer.copyInto(result, result.size - 20)
        return result
    }
    /**
     * Identical result to [rewrite], applied in place: validates every target first, then only
     * the selected function bodies and the SHA-1 footer are written. Streams the footer hashes
     * instead of loading and copying the whole bundle once per selected privacy group.
     */
    fun apply(file: File, targets: List<Target>) {
        RandomAccessFile(file, "rw").use { raf ->
            val length = raf.length()
            require(length >= 148) { "Truncated Hermes asset" }
            fun read(offset: Long, size: Int) = ByteArray(size).also { raf.seek(offset); raf.readFully(it) }
            val header = ByteBuffer.wrap(read(0, 128)).order(ByteOrder.LITTLE_ENDIAN)
            require(header.getInt(8) == 98 && header.getInt(32).toLong() == length) { "Invalid HBC98 file header" }
            require(streamDigestBytes(file, "SHA-1", length - 20).contentEquals(read(length - 20, 20))) {
                "Invalid HBC footer"
            }
            for (target in targets) {
                val compact = read(128L + target.id * 12L, 12)
                require(compact.contentEquals(hex(target.header))) { "HBC header changed: ${target.name} #${target.id}" }
                if (target.expandedHeaderHash.isNotEmpty()) {
                    val words = ByteBuffer.wrap(compact).order(ByteOrder.LITTLE_ENDIAN)
                    val expanded = (((words.getInt(4) ushr 14) and 255) shl 24) or (words.getInt(0) and 0x1ffffff)
                    require(digest(read(expanded.toLong(), 40)) == target.expandedHeaderHash) {
                        "HBC expanded header changed: ${target.name} #${target.id}"
                    }
                }
                require(digest(read(target.offset.toLong(), target.size)) == target.sha256) {
                    "HBC body changed: ${target.name} #${target.id}"
                }
            }
            for (target in targets) {
                val stub = stub(target)
                require(stub.size <= target.size)
                val body = ByteArray(target.size)
                stub.copyInto(body)
                raf.seek(target.offset.toLong())
                raf.write(body)
            }
            // Same-process writes are visible to the streamed read; no flush to disk needed.
            val footer = streamDigestBytes(file, "SHA-1", length - 20)
            raf.seek(length - 20)
            raf.write(footer)
        }
    }
}
