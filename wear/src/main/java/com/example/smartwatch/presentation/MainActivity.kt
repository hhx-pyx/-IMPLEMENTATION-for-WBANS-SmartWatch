package com.example.smartwatch.presentation

import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.example.smartwatch.R
import com.example.smartwatch.presentation.MyHsc.Ciphertext
import com.example.smartwatch.presentation.MyHsc.DoctorKeyPair
import com.example.smartwatch.presentation.MyHsc.SensorKeyPair

class MainActivity : AppCompatActivity() {
    // UI 控件
    private lateinit var tvMessage: TextView
    private lateinit var btnSigncrypt: Button
//    private lateinit var btnUnsigncrypt: Button
    private lateinit var tvResult: TextView

    // 加密核心实例
    private val myHsc by lazy { MyHsc.getInstance() }

    // 全局存储密钥和密文
    private var sensorKeyPair: SensorKeyPair? = null
    private var doctorKeyPair: DoctorKeyPair? = null
    private var groupPubKey: it.unisa.dia.gas.jpbc.Element? = null
    private var testCiphertext: Ciphertext? = null

    // 测试常量
    private val TEST_MESSAGE = "Heart Rate：Normal，Blood Pressure：Normal， Body Temperature：Normal"
    private val SENSOR_ID = "sensor_001"
    private val DOCTOR_ID = "doctor_001"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        // 绑定UI控件
        initView()
        // 初始化测试密钥（子线程执行）
        initTestKeys()
        // 设置按钮点击事件
        setButtonListeners()
    }

    /**
     * 绑定布局控件
     */
    private fun initView() {
        tvMessage = findViewById(R.id.tv_message)
        btnSigncrypt = findViewById(R.id.btn_signcrypt)
//        btnUnsigncrypt = findViewById(R.id.btn_unsigncrypt)
        tvResult = findViewById(R.id.tv_result)

        // 初始化显示
        tvMessage.text = "    Test Message：$TEST_MESSAGE"
//        btnUnsigncrypt.isEnabled = false // 未解签密前禁用
        tvResult.text = "等待密钥初始化..."
    }

    /**
     * 初始化传感器/医生/群组密钥（子线程执行，避免主线程阻塞）
     */
    private fun initTestKeys() {
        Thread {
            try {
                // 1. 生成传感器秘密值 + 假名 + 密钥对
                val sensorSecret = myHsc.setSensorSecretValue()
                val xs = sensorSecret[0]
                val Xs = sensorSecret[1]
                val sensorPid = myHsc.generatePseudonym(SENSOR_ID, xs, Xs)
                sensorKeyPair = myHsc.clcKeyGen(sensorPid, xs, Xs)

                // 2. 生成医生秘密值 + 假名 + 密钥对
                val doctorSecret = myHsc.setDoctorSecretValue()
                val xr = doctorSecret[0]
                val Xr = doctorSecret[1]
                val doctorPid = myHsc.generatePseudonym(DOCTOR_ID, xr, Xr)
                doctorKeyPair = myHsc.pkiKeyGen(doctorPid, xr, Xr)

                // 3. 生成群组密钥
                val groupKeys = myHsc.joinGroup()
                groupPubKey = groupKeys[1]

                // 主线程更新UI
                runOnUiThread {
//                    tvResult.text = "密钥初始化完成\n传感器假名：$sensorPid\n医生假名：$doctorPid"
                    tvResult.text = "密钥初始化完成"
                    btnSigncrypt.isEnabled = true
                }
            } catch (e: Exception) {
                runOnUiThread {
                    tvResult.text = "密钥初始化失败：${e.message}"
                }
            }
        }.start()
    }

    /**
     * 设置按钮点击事件（仅保留签密/解签密）
     */
    private fun setButtonListeners() {
        // 签密按钮
        btnSigncrypt.setOnClickListener {
            performSigncrypt()
        }

//        // 解签密按钮
//        btnUnsigncrypt.setOnClickListener {
//            performUnsigncrypt()
//        }
    }

    /**
     * 执行签密操作（异步）
     */
    private fun performSigncrypt() {
        val sensorKey = sensorKeyPair ?: return
        val doctorKey = doctorKeyPair ?: return
        val gpk = groupPubKey ?: return

        // 禁用按钮防止重复点击
        btnSigncrypt.isEnabled = false
        tvResult.text = "正在执行签密..."
        val signcryptStartTime = System.currentTimeMillis()

        // 异步调用签密方法
        myHsc.signcryptAsync(
            TEST_MESSAGE,
            sensorKey.pidS,
            doctorKey.pidR,
            sensorKey,
            doctorKey,
            gpk,
            object : MyHsc.OnOperationListener<Ciphertext> {
                override fun onSuccess(result: Ciphertext) {
                    // 计算签密耗时（毫秒）
                    val signcryptEndTime = System.currentTimeMillis()
                    val signcryptCostTime = signcryptEndTime - signcryptStartTime
                    // 签密成功，保存密文并更新UI
                    testCiphertext = result
                    tvResult.text = "   Success！\n     Cost Time：${signcryptCostTime} ms\n"
//                    btnUnsigncrypt.isEnabled = true
                    btnSigncrypt.isEnabled = true
                }

                override fun onError(error: String) {
                    // 签密失败
                    tvResult.text = "签密失败：$error"
                    btnSigncrypt.isEnabled = true
                }
            }
        )
    }

    /**
     * 执行解签密操作（异步）
     */
//    private fun performUnsigncrypt() {
//        val ciphertext = testCiphertext ?: return
//        val sensorKey = sensorKeyPair ?: return
//        val doctorKey = doctorKeyPair ?: return
//
//        // 禁用按钮防止重复点击
//        btnUnsigncrypt.isEnabled = false
//        tvResult.text = "正在执行解签密..."
//        val signcryptStartTime = System.currentTimeMillis()
//
//        // 异步调用解签密方法
//        myHsc.unsigncryptAsync(
//            ciphertext,
//            sensorKey,
//            doctorKey,
//            object : MyHsc.OnOperationListener<String> {
//                override fun onSuccess(result: String) {
//                    // 计算签密耗时（毫秒）
//                    val signcryptEndTime = System.currentTimeMillis()
//                    val signcryptCostTime = signcryptEndTime - signcryptStartTime
//                    // 解签密成功
//                    tvResult.text = "解签密成功！\n 耗时：${signcryptCostTime} ms\n $result"
//                    btnUnsigncrypt.isEnabled = true
//                }
//
//                override fun onError(error: String) {
//                    // 解签密失败
//                    tvResult.text = "解签密失败：$error"
//                    btnUnsigncrypt.isEnabled = true
//                }
//            }
//        )
//    }
}