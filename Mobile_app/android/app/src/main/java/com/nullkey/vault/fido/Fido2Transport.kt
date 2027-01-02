package com.nullkey.vault.fido

import android.app.Activity
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * `Phase 6E` native Android FIDO2 / CTAP2 transport (`zero external deps`):
 * - **NFC (`IsoDep`):** SELECT applet `A0000006472F0001`, sends CTAP2 CBOR via APDU `80 10 00 00`
 *   with `61 XX` / `00 C0 00 00 XX` chaining.
 * - **USB-C (`CTAPHID`):** 64-byte interrupt HID framing (`INIT 0x86`, `CBOR 0x90`, `KEEPALIVE 0xBB`).
 */
object Fido2Transport {
    private val FIDO2_SELECT_APDU = byteArrayOf(
        0x00, 0xA4.toByte(), 0x04, 0x00, 0x08,
        0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01,
        0x00,
    )

    private const val HID_BROADCAST_CID = 0xFFFFFFFF.toInt()
    private const val CTAPHID_INIT: Byte = 0x86.toByte()
    private const val CTAPHID_CBOR: Byte = 0x90.toByte()
    private const val CTAPHID_KEEPALIVE: Byte = 0xBB.toByte()
    private const val CTAPHID_ERROR: Byte = 0xBF.toByte()

    fun isNfcAvailable(activity: Activity): Boolean {
        return NfcAdapter.getDefaultAdapter(activity)?.isEnabled == true
    }

    fun findFidoUsbDevices(usbManager: UsbManager): List<UsbDevice> {
        return usbManager.deviceList.values.filter { findHidEndpoints(it) != null }
    }

    private data class HidBinding(
        val iface: UsbInterface,
        val epOut: UsbEndpoint,
        val epIn: UsbEndpoint,
    )

    private fun findHidEndpoints(device: UsbDevice): HidBinding? {
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            if (iface.interfaceClass != UsbConstants.USB_CLASS_HID) continue
            var epIn: UsbEndpoint? = null
            var epOut: UsbEndpoint? = null
            for (j in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(j)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_INT && ep.maxPacketSize == 64) {
                    if (ep.direction == UsbConstants.USB_DIR_IN) epIn = ep
                    else epOut = ep
                }
            }
            if (epIn != null && epOut != null) {
                return HidBinding(iface, epOut, epIn)
            }
        }
        return null
    }

    /** Send a single CTAP2 CBOR command over NFC `IsoDep` and return `[status_byte || cbor_payload]`. */
    fun transceiveNfc(tag: Tag, ctapCommand: ByteArray): ByteArray {
        val iso = IsoDep.get(tag) ?: error("Tag does not support ISO-DEP (FIDO2 NFC).")
        iso.connect()
        iso.timeout = 8_000
        try {
            val selResp = iso.transceive(FIDO2_SELECT_APDU)
            checkSwOk(selResp, "FIDO2 applet SELECT failed")

            val apdu = buildCtapNfcApdu(ctapCommand)
            val out = ByteArrayOutputStream()
            var resp = iso.transceive(apdu)
            while (true) {
                if (resp.size < 2) error("Truncated NFC APDU response.")
                val sw1 = resp[resp.size - 2].toInt() and 0xFF
                val sw2 = resp[resp.size - 1].toInt() and 0xFF
                if (resp.size > 2) out.write(resp, 0, resp.size - 2)
                when {
                    sw1 == 0x90 && sw2 == 0x00 -> return out.toByteArray()
                    sw1 == 0x61 -> {
                        val le = if (sw2 == 0) 0 else sw2
                        resp = iso.transceive(byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, le.toByte()))
                    }
                    else -> error("NFC APDU error: %02X%02X".format(sw1, sw2))
                }
            }
        } finally {
            runCatching { iso.close() }
        }
    }

    private fun buildCtapNfcApdu(data: ByteArray): ByteArray {
        return if (data.size <= 255) {
            byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, data.size.toByte()) + data + byteArrayOf(0x00)
        } else {
            byteArrayOf(
                0x80.toByte(), 0x10, 0x00, 0x00, 0x00,
                ((data.size shr 8) and 0xFF).toByte(),
                (data.size and 0xFF).toByte(),
            ) + data + byteArrayOf(0x00, 0x00)
        }
    }

    private fun checkSwOk(resp: ByteArray, msg: String) {
        if (resp.size < 2) error(msg)
        val sw1 = resp[resp.size - 2].toInt() and 0xFF
        val sw2 = resp[resp.size - 1].toInt() and 0xFF
        if (sw1 != 0x90 || sw2 != 0x00) error("$msg (%02X%02X)".format(sw1, sw2))
    }

    /** Send a single CTAP2 CBOR command over USB-C `CTAPHID` and return `[status_byte || cbor_payload]`. */
    fun transceiveUsb(
        usbManager: UsbManager,
        device: UsbDevice,
        ctapCommand: ByteArray,
    ): ByteArray {
        val binding = findHidEndpoints(device) ?: error("USB device is not a FIDO2 HID key.")
        val conn = usbManager.openDevice(device) ?: error("USB permission denied.")
        try {
            if (!conn.claimInterface(binding.iface, true)) error("Could not claim USB HID interface.")
            val cid = ctaphidInit(conn, binding.epOut, binding.epIn)
            ctaphidSend(conn, binding.epOut, cid, CTAPHID_CBOR, ctapCommand)
            return ctaphidRecv(conn, binding.epIn, cid)
        } finally {
            runCatching { conn.releaseInterface(binding.iface) }
            runCatching { conn.close() }
        }
    }

    private fun ctaphidInit(conn: UsbDeviceConnection, epOut: UsbEndpoint, epIn: UsbEndpoint): Int {
        val nonce = ByteArray(8)
        SecureRandom().nextBytes(nonce)
        ctaphidSend(conn, epOut, HID_BROADCAST_CID, CTAPHID_INIT, nonce)
        val resp = ctaphidRecvRaw(conn, epIn, HID_BROADCAST_CID, expectedCmd = CTAPHID_INIT)
        if (resp.size < 12) error("Short CTAPHID_INIT response.")
        for (i in 0 until 8) {
            if (resp[i] != nonce[i]) error("CTAPHID_INIT nonce mismatch.")
        }
        return ByteBuffer.wrap(resp, 8, 4).int
    }

    private fun ctaphidSend(
        conn: UsbDeviceConnection,
        epOut: UsbEndpoint,
        cid: Int,
        cmd: Byte,
        payload: ByteArray,
    ) {
        val init = ByteArray(64)
        ByteBuffer.wrap(init).apply {
            putInt(cid)
            put(cmd)
            putShort(payload.size.toShort())
        }
        var offset = minOf(payload.size, 57)
        System.arraycopy(payload, 0, init, 7, offset)
        if (conn.bulkTransfer(epOut, init, init.size, 3_000) < 0) error("USB HID write failed.")

        var seq = 0
        while (offset < payload.size) {
            val cont = ByteArray(64)
            ByteBuffer.wrap(cont).apply {
                putInt(cid)
                put((seq and 0x7F).toByte())
            }
            val n = minOf(payload.size - offset, 59)
            System.arraycopy(payload, offset, cont, 5, n)
            if (conn.bulkTransfer(epOut, cont, cont.size, 3_000) < 0) error("USB HID continuation write failed.")
            offset += n
            seq += 1
        }
    }

    private fun ctaphidRecv(conn: UsbDeviceConnection, epIn: UsbEndpoint, cid: Int): ByteArray {
        return ctaphidRecvRaw(conn, epIn, cid, expectedCmd = CTAPHID_CBOR)
    }

    private fun ctaphidRecvRaw(
        conn: UsbDeviceConnection,
        epIn: UsbEndpoint,
        cid: Int,
        expectedCmd: Byte,
    ): ByteArray {
        val buf = ByteArray(64)
        val deadline = System.currentTimeMillis() + 30_000L
        while (System.currentTimeMillis() < deadline) {
            val n = conn.bulkTransfer(epIn, buf, buf.size, 1_500)
            if (n < 7) continue
            val rCid = ByteBuffer.wrap(buf, 0, 4).int
            if (rCid != cid) continue
            val cmd = buf[4]
            if (cmd == CTAPHID_KEEPALIVE) continue
            if (cmd == CTAPHID_ERROR) error("CTAPHID error: 0x%02X".format(buf[7].toInt() and 0xFF))
            if (cmd != expectedCmd) continue
            val totalLen = ((buf[5].toInt() and 0xFF) shl 8) or (buf[6].toInt() and 0xFF)
            val out = ByteArrayOutputStream(totalLen)
            val first = minOf(totalLen, 57)
            out.write(buf, 7, first)
            var remaining = totalLen - first
            var seq = 0
            while (remaining > 0) {
                val rn = conn.bulkTransfer(epIn, buf, buf.size, 3_000)
                if (rn < 5) error("Truncated CTAPHID continuation packet.")
                if (ByteBuffer.wrap(buf, 0, 4).int != cid) continue
                if ((buf[4].toInt() and 0xFF) != seq) error("Out-of-order CTAPHID packet.")
                val take = minOf(remaining, 59)
                out.write(buf, 5, take)
                remaining -= take
                seq += 1
            }
            return out.toByteArray()
        }
        error("Timed out waiting for security key touch.")
    }

    /**
     * Minimal CTAP2 CBOR field extractor (bounded; zero external deps) for:
     * - `getKeyAgreement` -> `(x[32], y[32])`
     * - `makeCredential` -> `credentialId`
     * - `getAssertion` -> `hmac-secret` encrypted extension bytes
     */
    fun parseKeyAgreementXY(ctapResp: ByteArray): Pair<ByteArray, ByteArray> {
        require(ctapResp.isNotEmpty() && ctapResp[0].toInt() == 0) {
            "CTAP2 getKeyAgreement failed (status=0x%02X)".format(ctapResp.firstOrNull()?.toInt()?.and(0xFF) ?: -1)
        }
        val top = decodeCborValue(ctapResp, 1).first as? Map<*, *> ?: error("Invalid getKeyAgreement CBOR map")
        val cose = top[1L] as? Map<*, *> ?: error("Missing COSE key in getKeyAgreement")
        val x = cose[-2L] as? ByteArray ?: error("Missing P-256 X coordinate")
        val y = cose[-3L] as? ByteArray ?: error("Missing P-256 Y coordinate")
        return x to y
    }

    fun parseCredentialIdFromMakeCredential(ctapResp: ByteArray): ByteArray {
        require(ctapResp.isNotEmpty() && ctapResp[0].toInt() == 0) {
            "CTAP2 makeCredential failed (status=0x%02X)".format(ctapResp.firstOrNull()?.toInt()?.and(0xFF) ?: -1)
        }
        val top = decodeCborValue(ctapResp, 1).first as? Map<*, *> ?: error("Invalid makeCredential map")
        val authData = top[2L] as? ByteArray ?: error("Missing authData")
        if (authData.size < 55) error("authData too short")
        val idLen = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
        if (55 + idLen > authData.size) error("Invalid credentialId length")
        return authData.copyOfRange(55, 55 + idLen)
    }

    fun parseHmacSecretFromAssertion(ctapResp: ByteArray): ByteArray {
        require(ctapResp.isNotEmpty() && ctapResp[0].toInt() == 0) {
            "CTAP2 getAssertion failed (status=0x%02X)".format(ctapResp.firstOrNull()?.toInt()?.and(0xFF) ?: -1)
        }
        val top = decodeCborValue(ctapResp, 1).first as? Map<*, *> ?: error("Invalid getAssertion map")
        val authData = top[2L] as? ByteArray ?: error("Missing authData")
        if (authData.size < 37) error("Assertion authData too short")
        val flags = authData[32].toInt() and 0xFF
        if ((flags and 0x80) == 0) error("Security key returned no hmac-secret extension")
        val ext = decodeCborValue(authData, 37).first as? Map<*, *> ?: error("Invalid extension map")
        return ext["hmac-secret"] as? ByteArray ?: error("Missing hmac-secret output")
    }

    private fun decodeCborValue(data: ByteArray, offset: Int, depth: Int = 0): Pair<Any?, Int> {
        require(depth <= 12 && offset < data.size) { "CBOR bounds exceeded" }
        val ib = data[offset].toInt() and 0xFF
        val major = ib ushr 5
        val ai = ib and 0x1F
        var idx = offset + 1
        val arg: Long = when {
            ai < 24 -> ai.toLong()
            ai == 24 -> { require(idx + 1 <= data.size); (data[idx++].toInt() and 0xFF).toLong() }
            ai == 25 -> {
                require(idx + 2 <= data.size)
                val v = ((data[idx].toInt() and 0xFF) shl 8) or (data[idx + 1].toInt() and 0xFF)
                idx += 2; v.toLong()
            }
            ai == 26 -> {
                require(idx + 4 <= data.size)
                val v = ByteBuffer.wrap(data, idx, 4).int.toLong() and 0xFFFFFFFFL
                idx += 4; v
            }
            else -> error("Unsupported CBOR length encoding: $ai")
        }
        return when (major) {
            0 -> arg to idx
            1 -> (-1L - arg) to idx
            2 -> {
                val n = arg.toInt(); require(n >= 0 && idx + n <= data.size)
                data.copyOfRange(idx, idx + n) to (idx + n)
            }
            3 -> {
                val n = arg.toInt(); require(n >= 0 && idx + n <= data.size)
                String(data, idx, n, Charsets.UTF_8) to (idx + n)
            }
            4 -> {
                val list = ArrayList<Any?>(arg.toInt().coerceAtMost(64))
                repeat(arg.toInt()) {
                    val (v, next) = decodeCborValue(data, idx, depth + 1)
                    list.add(v); idx = next
                }
                list to idx
            }
            5 -> {
                val map = LinkedHashMap<Any?, Any?>()
                repeat(arg.toInt()) {
                    val (k, nk) = decodeCborValue(data, idx, depth + 1)
                    val (v, nv) = decodeCborValue(data, nk, depth + 1)
                    map[k] = v; idx = nv
                }
                map to idx
            }
            7 -> when (ai) {
                20 -> false to idx
                21 -> true to idx
                22 -> null to idx
                else -> arg to idx
            }
            else -> error("Unsupported CBOR major type $major")
        }
    }
}
