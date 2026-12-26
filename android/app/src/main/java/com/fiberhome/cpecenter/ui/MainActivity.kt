package com.fiberhome.cpecenter.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.fiberhome.cpecenter.databinding.ActivityMainBinding
import com.fiberhome.cpecenter.service.CpeMonitorService

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
            }
        }

        ContextCompat.startForegroundService(this, Intent(this, CpeMonitorService::class.java))

        binding.webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            useWideViewPort = true
            loadWithOverviewMode = true
        }
        var retryCount = 0
        binding.webView.webViewClient = object : WebViewClient() {
            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                if (request?.isForMainFrame == true &&
                    request.url?.host == "127.0.0.1" &&
                    retryCount < 6
                ) {
                    retryCount++
                    view?.postDelayed({ view.loadUrl("http://127.0.0.1:8686") }, 500)
                }
            }
        }
        binding.webView.webChromeClient = WebChromeClient()
        binding.webView.setDownloadListener { url, _, _, _, _ ->
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }

        // Wait briefly for NanoHTTPD to bind, then load local panel
        binding.webView.postDelayed({
            binding.lanUrlText.text = "局域网: ${CpeMonitorService.currentLanUrl}"
            binding.webView.loadUrl("http://127.0.0.1:8686")
        }, 450)

        binding.lanUrlText.setOnClickListener {
            val url = CpeMonitorService.currentLanUrl
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("LAN URL", url))
            Toast.makeText(this, "已复制局域网地址: $url", Toast.LENGTH_SHORT).show()
        }

        binding.btnReload.setOnClickListener {
            binding.lanUrlText.text = "局域网: ${CpeMonitorService.currentLanUrl}"
            binding.webView.reload()
        }

        binding.btnBattery.setOnClickListener {
            requestIgnoreBatteryOptimizations()
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (binding.webView.canGoBack()) binding.webView.goBack()
                else moveTaskToBack(true)
            }
        })
    }

    @SuppressLint("BatteryLife")
    private fun requestIgnoreBatteryOptimizations() {
        val pm = getSystemService(PowerManager::class.java)
        if (!pm.isIgnoringBatteryOptimizations(packageName)) {
            try {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } catch (_: Exception) {
                try {
                    startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                } catch (_: Exception) {
                    Toast.makeText(this, "请在系统设置→电池/应用启动管理中允许后台活动", Toast.LENGTH_LONG).show()
                }
            }
        } else {
            Toast.makeText(this, "已加入电池白名单；请在鸿蒙设置→应用启动管理开启允许后台活动", Toast.LENGTH_LONG).show()
        }
    }
}
