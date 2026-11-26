package com.voria.umsh.services.map

import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import okhttp3.Interceptor
import okhttp3.OkHttpClient

/**
 * The HTTP client MapLibre fetches tiles with. It sends a neutral
 * User-Agent naming the app and nothing about the user or the phone, and no
 * cookies. Tests install [refusing], which fails every request and counts
 * it, so a stray fetch is loud.
 */
class MapNetwork private constructor(val client: OkHttpClient) {
    /** Requests [refusing] turned away; always 0 for the real client. */
    val refused: Int get() = refusals.get()

    private val refusals = AtomicInteger()

    companion object {
        /** No version, device or locale: the same for every phone. */
        const val USER_AGENT = "UMSH-Android"

        fun real(): MapNetwork = MapNetwork(
            OkHttpClient.Builder()
                .addInterceptor(Interceptor { chain ->
                    chain.proceed(chain.request().newBuilder().header("User-Agent", USER_AGENT).build())
                })
                .build(),
        )

        /** Fails every request before it leaves, counting each. */
        fun refusing(): MapNetwork {
            lateinit var network: MapNetwork
            network = MapNetwork(
                OkHttpClient.Builder()
                    .addInterceptor(Interceptor { chain ->
                        network.refusals.incrementAndGet()
                        throw IOException("map requests are refused here: ${chain.request().url.host}")
                    })
                    .build(),
            )
            return network
        }
    }
}
