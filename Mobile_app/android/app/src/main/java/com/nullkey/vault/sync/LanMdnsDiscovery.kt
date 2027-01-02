package com.nullkey.vault.sync

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

data class DiscoveredLanPeer(
    val serviceName: String,
    val hostIp: String,
    val port: Int,
)

/**
 * `Phase 6E` zero-dependency local mDNS discovery (`_nullkey._tcp.`) via Android `NsdManager`.
 * Filters strictly through [ipValidator] (Rust `pake_is_valid_lan_ip`) so non-private IPs,
 * loopback, and link-local hosts are never surfaced.
 */
class LanMdnsDiscovery(
    context: Context,
    private val ipValidator: (String) -> Boolean,
    private val onPeersChanged: (List<DiscoveredLanPeer>) -> Unit,
) {
    private val nsd = context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val found = LinkedHashMap<String, DiscoveredLanPeer>()
    private var listener: NsdManager.DiscoveryListener? = null

    fun start() {
        stop()
        val manager = nsd ?: return
        val dl = object : NsdManager.DiscoveryListener {
            override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {
                stop()
            }

            override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {}
            override fun onDiscoveryStarted(serviceType: String?) {}
            override fun onDiscoveryStopped(serviceType: String?) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                @Suppress("DEPRECATION")
                manager.resolveService(
                    serviceInfo,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(si: NsdServiceInfo?, errorCode: Int) {}
                        override fun onServiceResolved(resolved: NsdServiceInfo) {
                            @Suppress("DEPRECATION")
                            val ip = resolved.host?.hostAddress ?: return
                            if (!ipValidator(ip)) return
                            val peer = DiscoveredLanPeer(
                                serviceName = resolved.serviceName.orEmpty(),
                                hostIp = ip,
                                port = resolved.port,
                            )
                            synchronized(found) {
                                found[peer.serviceName] = peer
                                onPeersChanged(found.values.toList())
                            }
                        }
                    },
                )
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                synchronized(found) {
                    found.remove(serviceInfo.serviceName.orEmpty())
                    onPeersChanged(found.values.toList())
                }
            }
        }
        listener = dl
        runCatching { manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, dl) }
    }

    fun stop() {
        val manager = nsd
        val dl = listener
        listener = null
        if (manager != null && dl != null) {
            runCatching { manager.stopServiceDiscovery(dl) }
        }
        synchronized(found) { found.clear() }
    }

    companion object {
        const val SERVICE_TYPE = "_nullkey._tcp."
    }
}
