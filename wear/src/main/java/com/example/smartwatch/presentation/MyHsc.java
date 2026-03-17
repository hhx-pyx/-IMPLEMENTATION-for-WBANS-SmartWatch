package com.example.smartwatch.presentation;

import android.os.Handler;
import android.os.Looper;

import org.jetbrains.annotations.Nullable;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.a.TypeACurveGenerator;

/**
 * 适配 Android 的加密方案核心类（单例模式 + 异步方法封装）
 */
public class MyHsc {
    // 单例实例
    private static volatile MyHsc instance;

    // JPBC 核心对象
    private static Pairing bp;
    private static Element P; // G1生成元
    private static Element P_pub; // KGC公钥 (s*P)
    private static Element T_pub; // TA公钥 (α*P)
    private static Element C_pub; // CA公钥 (β*P)
    private static Element s; // KGC主密钥（Zr）
    private static Element α; // TA主密钥（Zr）
    private static Element β; // CA主密钥（Zr）
    private static int zrByteLength; // Zr元素字节长度


    // 哈希算法
    private static final String HASH_ALG = "SHA-256";

    // H0: {0,1}* → Zr*
    private static Element H0(byte[] input) {
        return hashToZr(input);
    }

    // H1: {0,1}* → Zr*
    private static Element H1(byte[] input) {
        return hashToZr(input);
    }

    // H2: {0,1}* × G1 × G1 × G1 → Zr*
    private static Element H2(byte[] pid, Element X, Element Y, Element Ppub) {
        byte[] combined = concat(pid, X.toBytes(), Y.toBytes(), Ppub.toBytes());
        return hashToZr(combined);
    }

    // H3: G1 × G1 × {0,1}* × {0,1}* × byte[] → Zr*
    private static Element H3(Element U, Element W, byte[] pidS, byte[] pidR, byte[] t) {
        byte[] combined = concat(U.toBytes(), W.toBytes(), pidS, pidR, t);
        return hashToZr(combined);
    }

    // H4: G1 × Zr × G1 × byte[] → Zr*（C为消息哈希+随机数，满足Element长度）
    private static Element H4(Element U, Element C, Element PKs1, byte[] t) {
        byte[] combined = concat(U.toBytes(), C.toBytes(), PKs1.toBytes(), t);
        return hashToZr(combined);
    }

    // H5: {0,1}* → Zr*（用于消息哈希）
    private static Element H5(byte[] input) {
        return hashToZr(input);
    }

    // 辅助：字节数组拼接
    private static byte[] concat(byte[]... arrays) {
        int totalLen = 0;
        for (byte[] arr : arrays) totalLen += arr.length;
        byte[] result = new byte[totalLen];
        int offset = 0;
        for (byte[] arr : arrays) {
            System.arraycopy(arr, 0, result, offset, arr.length);
            offset += arr.length;
        }
        return result;
    }

    // 辅助：哈希到Zr群
    private static Element hashToZr(byte[] input) {
        try {
            MessageDigest md = MessageDigest.getInstance(HASH_ALG);
            byte[] hash = md.digest(input);
            return bp.getZr().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("哈希函数执行失败", e);
        }
    }

    // 辅助：异或运算（长度自动对齐）
    private static byte[] xor(byte[] a, byte[] b) {
        int len = Math.max(a.length, b.length);
        byte[] result = new byte[len];
        for (int i = 0; i < len; i++) {
            byte aByte = (i < a.length) ? a[i] : 0;
            byte bByte = (i < b.length) ? b[i] : 0;
            result[i] = (byte) (aByte ^ bByte);
        }
        return result;
    }

    // 辅助：扩展短密钥到目标长度（解决异或乱码）
    private static byte[] expandKey(byte[] shortKey, int targetLen) {
        List<byte[]> hashParts = new ArrayList<>();
        int totalLen = 0;
        int counter = 0;
        while (totalLen < targetLen) {
            byte[] input = concat(shortKey, String.valueOf(counter).getBytes(StandardCharsets.UTF_8));
            try {
                MessageDigest md = MessageDigest.getInstance(HASH_ALG);
                byte[] hash = md.digest(input);
                hashParts.add(hash);
                totalLen += hash.length;
                counter++;
            } catch (NoSuchAlgorithmException e) {
                throw new RuntimeException("密钥扩展失败", e);
            }
        }
        byte[] expanded = concat(hashParts.toArray(new byte[0][]));
        return Arrays.copyOf(expanded, targetLen);
    }



    // 密文结构（核心修改：拆分C和消息密文）
    public static class Ciphertext {
        Element C;          // Zr：H4输入（消息哈希+随机数，长度固定）
        Element σ;          // Zr：签名组件
        Element U;          // G1：随机点组件
        byte[] CT;          // byte[]：等式测试组件
        Element CW;         // G1：解密辅助组件
        byte[] t;           // byte[]：时间戳
        String pidS;        // 发送者伪身份
        String pidR;        // 接收者伪身份
        byte[] encryptedMsg;// byte[]：消息异或密文（无长度限制，核心新增）
        byte[] mLen;        // 原始消息长度

        @Override
        public String toString() {
            return "Ciphertext{" +
                    "C=" + C +
                    ", σ=" + σ +
                    ", U=" + U +
                    ", CW=" + CW +
                    ", CT=" + new String(CT, StandardCharsets.UTF_8) +
                    ", t=" + new String(t, StandardCharsets.UTF_8) +
                    ", pidS='" + pidS + '\'' +
                    ", pidR='" + pidR + '\'' +
                    '}';
        }
    }

    // 传感器密钥对（严格你的定义）
    public static class SensorKeyPair {
        Element xs;    // 自有私钥（Zr）
        Element psks;  // KGC部分私钥（psks=rs+s·h2，Zr）
        Element PKs1;  // Xs=xs·P（G1）
        Element PKs2;  // Ys=rs·P（G1）
        String pidS;   // 伪身份

        // Getter 方法
//        public String getPidS() { return pidS; }
//        public Element getxs() { return xs; }
//        public Element getXs() { return Xs; } // 修正：原可能笔误，实际应为 getXs()/getXsPublic()
    }

    // 医生密钥对（PKI）
    public static class DoctorKeyPair {
        Element SKr; // Zr：私钥 SKr = xr + yr
        Element PKr; // G1：公钥 PKr = Xr + Yr
        String pidR; // 伪身份
        byte[] cert; // 证书

        public DoctorKeyPair(Element SKr, Element PKr, String pidR, byte[] cert) {
            this.SKr = SKr;
            this.PKr = PKr;
            this.pidR = pidR;
            this.cert = cert;
        }
    }

    // 异步回调接口（统一处理成功/失败）
    public interface OnOperationListener<T> {
        void onSuccess(T result);
        void onError(String error);
    }

    // ==================== 单例初始化 ====================
    private MyHsc() {
        // 初始化系统参数（Android 子线程执行，避免主线程阻塞）
        setup();
    }

    // 双重校验锁单例（保证线程安全）
    public static MyHsc getInstance() {
        if (instance == null) {
            synchronized (MyHsc.class) {
                if (instance == null) {
                    instance = new MyHsc();
                }
            }
        }
        return instance;
    }

    // ==================== 系统初始化（原有 setup 方法） ====================
    private void setup() {
        try {
            // 生成 TypeA 曲线参数（适配 Android，降低参数规模避免性能问题）
            TypeACurveGenerator pg = new TypeACurveGenerator(192, 192);
            PairingParameters pp = pg.generate();
            bp = PairingFactory.getPairing(pp);

            P = bp.getG1().newRandomElement().getImmutable();
            s = bp.getZr().newRandomElement().getImmutable();
            P_pub = P.powZn(s).getImmutable();
            α = bp.getZr().newRandomElement().getImmutable();
            T_pub = P.powZn(α).getImmutable();
            β = bp.getZr().newRandomElement().getImmutable();
            C_pub = P.powZn(β).getImmutable();
            zrByteLength = bp.getZr().newElement().toBytes().length;
        } catch (Exception e) {
            throw new RuntimeException("系统参数初始化失败：" + e.getMessage());
        }
    }

    // ==================== 密钥生成相关方法 ====================
    /**
     * 生成传感器秘密值
     */
    public Element[] setSensorSecretValue() {
        Element xs = bp.getZr().newRandomElement().getImmutable();
        Element Xs = P.powZn(xs).getImmutable();
        return new Element[]{xs, Xs};
    }

    /**
     * 生成医生秘密值
     */
    public Element[] setDoctorSecretValue() {
        Element xr = bp.getZr().newRandomElement().getImmutable();
        Element Xr = P.powZn(xr).getImmutable();
        return new Element[]{xr, Xr};
    }

    /**
     * 生成假名
     */
    public String generatePseudonym(String ID, Element x, Element X) {
        try {
            Element xTpub = X.powZn(α).getImmutable();
            Element h0 = H0(xTpub.toBytes());
            byte[] VID = xor(ID.getBytes(StandardCharsets.UTF_8), h0.toBytes());
            Element h1 = H1(concat(ID.getBytes(StandardCharsets.UTF_8), xTpub.toBytes()));
            byte[] AID = xor(ID.getBytes(StandardCharsets.UTF_8), h1.toBytes());
            return new String(concat(AID, ":".getBytes(), String.valueOf(System.currentTimeMillis()).getBytes()), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("生成假名失败：" + e.getMessage());
        }
    }

    /**
     * 传感器密钥对生成
     */
    public SensorKeyPair clcKeyGen(String pidS, Element xs, Element Xs) {
        Element rs = bp.getZr().newRandomElement().getImmutable();
        Element Ys = P.powZn(rs).getImmutable(); // Ys=rs·P
        Element h2 = H2(pidS.getBytes(StandardCharsets.UTF_8), Xs, Ys, P_pub).getImmutable();
        Element psks = rs.add(s.mulZn(h2)).getImmutable(); // psks=rs+s·h2

        SensorKeyPair keyPair = new SensorKeyPair();
        keyPair.xs = xs;
        keyPair.psks = psks;
        keyPair.PKs1 = Xs;
        keyPair.PKs2 = Ys;
        keyPair.pidS = pidS;
        return keyPair;
    }

    /**
     * 医生密钥对生成
     */
    public DoctorKeyPair pkiKeyGen(String pidR, Element xr, Element Xr) {
        Element yr = bp.getZr().newRandomElement().getImmutable();
        Element Yr = P.powZn(yr).getImmutable();
        Element SKr = xr.add(yr).getImmutable();
        Element PKr = Xr.add(Yr).getImmutable();
        Element hPKr = hashToZr(PKr.toBytes());
        byte[] cert = hPKr.mulZn(β).toBytes();

        return new DoctorKeyPair(SKr, PKr, pidR, cert);
    }

    /**
     * 加入群组生成群组密钥
     */
    public Element[] joinGroup() {
        Element GSK = bp.getZr().newRandomElement().getImmutable();
        Element GPK = P.powZn(GSK).getImmutable();
        return new Element[]{GSK, GPK};
    }

    /**
     * 生成陷门
     */
    public Element generateTrapdoor(Element GSK) {
        return GSK.getImmutable();
    }

    // ==================== 签密/解签密核心方法 ====================
    /**
     * 签密（同步方法，Android 中需在子线程调用）
     */
    public Ciphertext signcrypt(String m, String pidS, String pidR,
                                SensorKeyPair sensorKey, DoctorKeyPair doctorKey, Element GPK)  {
        try {
            // 1. 生成随机数ui
            Element ui = bp.getZr().newRandomElement().getImmutable();
            Element U = P.powZn(ui).getImmutable();

            // 2. 计算CW和W
            Element CW = U.powZn(sensorKey.xs).getImmutable();
            Element W = doctorKey.PKr.powZn(ui.mulZn(sensorKey.xs).getImmutable()).getImmutable();

            // 3. 处理消息（异或+无长度限制存储）
            byte[] t = String.valueOf(System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8);
            Element h3 = H3(U, W, pidS.getBytes(StandardCharsets.UTF_8), pidR.getBytes(StandardCharsets.UTF_8), t).getImmutable();
            byte[] mBytes = m.getBytes(StandardCharsets.UTF_8);
            byte[] mLen = String.valueOf(mBytes.length).getBytes();
            // 扩展h3密钥到消息长度
            byte[] shortH3 = h3.toBytes();
            byte[] expandedH3 = expandKey(shortH3, mBytes.length);
            byte[] encryptedMsg = xor(mBytes, expandedH3); // 消息密文直接存byte[]（无长度限制）

            // 4. 生成C（H4输入：消息哈希+随机数，长度固定）
            Element msgHash = H5(mBytes).getImmutable();
            Element C = msgHash.add(ui).getImmutable(); // C=消息哈希+ui（Zr Element，长度固定）

            // 5. 计算σ
            Element h4 = H4(U, C, sensorKey.PKs1, t).getImmutable();
            Element h4_xs = h4.mulZn(sensorKey.xs).getImmutable();
            Element σ = ui.add(h4_xs).add(sensorKey.psks).getImmutable();

            // 6. 计算CT
            Element H5m = H5(mBytes).getImmutable();
            Element uiH5m = H5m.mulZn(ui).getImmutable();
            Element uiGPK = GPK.mulZn(ui).getImmutable();
            Element h0 = H0(uiGPK.toBytes());
            byte[] CT = xor(uiH5m.toBytes(), h0.toBytes());


            // 构建密文（拆分C和消息密文）
            Ciphertext ciphertext = new Ciphertext();
            ciphertext.C = C;
            ciphertext.σ = σ;
            ciphertext.U = U;
            ciphertext.CT = CT;
            ciphertext.CW = CW;
            ciphertext.t = t;
            ciphertext.pidS = pidS;
            ciphertext.pidR = pidR;
            ciphertext.encryptedMsg = encryptedMsg; // 消息密文存byte[]
            ciphertext.mLen = mLen;

            return ciphertext;
        } catch (Exception e) {
            throw new RuntimeException("MyHsc签密失败：" + e.getMessage());
        }
    }

    /**
     * 解签密（同步方法，Android 中需在子线程调用）
     */
    public String unsigncrypt(Ciphertext θ, SensorKeyPair sensorKey, DoctorKeyPair doctorKey) {
        try {
            long  startTime = System.currentTimeMillis();

            // 2. 提取参数
            Element Ui = θ.U.getImmutable();
            Element Xs = sensorKey.PKs1.getImmutable();
            Element Ys = sensorKey.PKs2.getImmutable();
            String pidS = sensorKey.pidS;
            Element Ppub = P_pub.getImmutable();

            // 3. 计算h4和h2
            Element h4 = H4(Ui, θ.C, Xs, θ.t).getImmutable();
            Element h2 = H2(pidS.getBytes(StandardCharsets.UTF_8), Xs, Ys, Ppub).getImmutable();

            // 4. 验证σ公式
            Element σ = θ.σ.getImmutable();
            Element sigma_P = P.powZn(σ).getImmutable();
            Element h4_Xs = Xs.powZn(h4).getImmutable();
            Element h2_Ppub = Ppub.powZn(h2).getImmutable();
            Element rightSide = Ui.add(h4_Xs).add(Ys).add(h2_Ppub).getImmutable();

            long endTime = System.currentTimeMillis();
            System.out.println("验证签密耗时：" + (endTime - startTime) + "ms");

            if (!sigma_P.isEqual(rightSide)) {
                throw new RuntimeException("签密验证失败：σ公式不匹配");
            }

            // 5. 解密消息（直接用byte[]密文，无Element截断）
            Element W_prime = θ.CW.powZn(doctorKey.SKr.getImmutable()).getImmutable();
            Element h3 = H3(Ui, W_prime, θ.pidS.getBytes(StandardCharsets.UTF_8),
                    θ.pidR.getBytes(StandardCharsets.UTF_8), θ.t).getImmutable();
            // 扩展h3密钥到原始消息长度
            int originalLen = Integer.parseInt(new String(θ.mLen, StandardCharsets.UTF_8));
            byte[] shortH3 = h3.toBytes();
            byte[] expandedH3 = expandKey(shortH3, originalLen);
            // 直接解密byte[]消息密文（无Element截断）
            byte[] mBytes = xor(θ.encryptedMsg, expandedH3);
            mBytes = Arrays.copyOfRange(mBytes, 0, originalLen);

            // 3. 这里简化处理，实际场景需根据哈希反查/解密消息
            // （注：真实加密方案需补充对称加密层，此处为演示）
            return "解密消息：" + new String(mBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("解签密失败：" + e.getMessage());
        }
    }

    // ==================== 批量验证/相等性测试/异常检测 ====================
    /**
     * 批量验证
     */
    public boolean batchVerify(List<Ciphertext> ciphertexts, List<SensorKeyPair> sensorKeys) {
        try {
            if (ciphertexts.size() != sensorKeys.size()) {
                throw new IllegalArgumentException("密文与密钥数量不匹配");
            }

            int n = ciphertexts.size();
            Random random = new Random();
            int[] a = new int[n];
            Element sigma_agg = bp.getZr().newZeroElement().getImmutable();
            Element right_agg = bp.getG1().newZeroElement().getImmutable();

            for (int i = 0; i < n; i++) {
                a[i] = i+1;
//            a[i] = bp.getZr().newElement(random.nextInt(1024) + 1).getImmutable();
            }
            //打乱顺序
            for (int i = n - 1; i > 0; i--) {
                int j = random.nextInt(i + 1); // 生成0~i的随机索引
                // 交换aInt[i]和aInt[j]
                int temp = a[i];
                a[i] = a[j];
                a[j] = temp;
            }

            for (int i = 0; i < n; i++) {
                Ciphertext θ = ciphertexts.get(i);
                SensorKeyPair key = sensorKeys.get(i);
                sigma_agg = sigma_agg.add(θ.σ.mul(BigInteger.valueOf(a[i]))).getImmutable();
//            sigma_agg = sigma_agg.add(θ.σ).getImmutable();

                Element h4 = H4(θ.U, θ.C, key.PKs1, θ.t).getImmutable();
                Element h2 = H2(key.pidS.getBytes(), key.PKs1, key.PKs2, P_pub).getImmutable();
                Element h4_Xs = key.PKs1.powZn(h4).getImmutable();    // h4 · Xs
                Element h2_Ppub = P_pub.powZn(h2).getImmutable();      // h2 · Ppub
                Element singleRight = θ.U.add(h4_Xs).add(key.PKs2).add(h2_Ppub).getImmutable();

                right_agg = right_agg.add(singleRight.pow(BigInteger.valueOf(a[i]))).getImmutable();
//            right_agg = right_agg.add(singleRight).getImmutable();

            }

            return P.powZn(sigma_agg).isEqual(right_agg);
        } catch (Exception e) {
            throw new RuntimeException("批量验证失败：" + e.getMessage());
        }
    }

    /**
     * 相等性测试
     */
    public boolean equalityTest(Ciphertext C, Ciphertext C1, Element td) {
        try {
            // 1. 计算 C 的 T（严格匹配公式：T = C_T ⊕ H0(tdU_i)）
            Element tdU = C.U.mulZn(td).getImmutable(); // 公式中的tdU_i
            Element H0_tdU = H0(tdU.toBytes()).getImmutable(); // 公式中的H0(tdU_i)
            byte[] T_bytes = xor(C.CT, H0_tdU.toBytes()); // 公式中的T = C_T ⊕ H0(tdU_i)
            Element T = bp.getZr().newElementFromHash(T_bytes, 0, T_bytes.length).getImmutable(); // T转换为Zr数

            // 2. 计算 C1 的 T'（严格匹配公式：T' = C_T' ⊕ H0(tdU_i')）
            Element tdU1 = C1.U.mulZn(td).getImmutable(); // 公式中的tdU_i'
            Element H0_tdU1 = H0(tdU1.toBytes()).getImmutable(); // 公式中的H0(tdU_i')
            byte[] T1_bytes = xor(C1.CT, H0_tdU1.toBytes()); // 公式中的T' = C_T' ⊕ H0(tdU_i')
            Element T1 = bp.getZr().newElementFromHash(T1_bytes, 0, T1_bytes.length).getImmutable(); // T'转换为Zr数

            // 3. 验证公式：T·U_i' == T'·U_i
            Element left = C1.U.mulZn(T).getImmutable();  // T·U_i'
            Element right = C.U.mulZn(T1).getImmutable(); // T'·U_i

            return left.isEqual(right);
        } catch (Exception e) {
            throw new RuntimeException("相等性测试失败：" + e.getMessage());
        }
    }

    /**
     * 批量相等性测试（可选扩展）
     */
    public boolean batchEqualityTest(Ciphertext refCipher, List<Ciphertext> ciphers, Element td) {
        // 步骤1：计算参考密文的 T（公式步骤1：T = C_T ⊕ H0(tdU_i)）
        Element refU_td = refCipher.U.mulZn(td).getImmutable(); // td·U_i（参考密文的U）
        Element H0_refU_td = H0(refU_td.toBytes()).getImmutable(); // H0(tdU_i)
        byte[] T_ref_bytes = xor(refCipher.CT, H0_refU_td.toBytes()); // T = C_T ⊕ H0(tdU_i)
        Element T_ref = bp.getZr().newElementFromHash(T_ref_bytes, 0, T_ref_bytes.length).getImmutable(); // T转换为Zr数

        // 步骤2：计算待测试密文的 T_j 并聚合（公式步骤2-3：T_agg=ΣT_j，U_agg=ΣU_j）
        Element T_agg = bp.getZr().newZeroElement().getImmutable(); // 初始化T的聚合值
        Element U_agg = bp.getG1().newZeroElement().getImmutable(); // 初始化U的聚合值

        for (Ciphertext θ : ciphers) {
            // 计算单个密文的 T_j（公式步骤2：T_j = C_T,j ⊕ H0(tdU_j)）
            Element Uj_td = θ.U.mulZn(td).getImmutable(); // td·U_j
            Element H0_Uj_td = H0(Uj_td.toBytes()).getImmutable(); // H0(tdU_j)
            byte[] Tj_bytes = xor(θ.CT, H0_Uj_td.toBytes()); // T_j = C_T,j ⊕ H0(tdU_j)
            Element Tj = bp.getZr().newElementFromHash(Tj_bytes, 0, Tj_bytes.length).getImmutable(); // T_j转换为Zr数

            // 聚合（公式步骤3：T_agg=ΣT_j，U_agg=ΣU_j）
            T_agg = T_agg.add(Tj).getImmutable();
            U_agg = U_agg.add(θ.U).getImmutable();
        }

        // 步骤3：验证等式（公式步骤4：T·U_agg ≟ T_agg·U_i）
        Element left = U_agg.mulZn(T_ref).getImmutable();  // T·U_agg
        Element right = refCipher.U.mulZn(T_agg).getImmutable(); // T_agg·U_i

        return left.isEqual(right);
    }

    /**
     * 异常密文检测
     */
    public List<Ciphertext> detectAbnormal(Ciphertext refCipher, List<Ciphertext> ciphers, Element td) {
        List<Ciphertext> abnormal = new ArrayList<>();
        if (ciphers.size() <= 1) {
            if (!batchEqualityTest(refCipher, ciphers, td)) {
                abnormal.addAll(ciphers);
            }
            return abnormal;
        }

        int mid = ciphers.size() / 2;
        List<Ciphertext> left = ciphers.subList(0, mid);
        List<Ciphertext> right = ciphers.subList(mid, ciphers.size());

        if (!batchEqualityTest(refCipher, left, td)) {
            abnormal.addAll(detectAbnormal(refCipher, left, td));
        }
        if (!batchEqualityTest(refCipher, right, td)) {
            abnormal.addAll(detectAbnormal(refCipher, right, td));
        }

        return abnormal;
    }

    // ==================== 异步封装方法（Android 主线程安全） ====================
    /**
     * 异步签密
     */
    public void signcryptAsync(String message, String pidS, String pidR,
                               SensorKeyPair sensorKey, DoctorKeyPair doctorKey, Element GPK,
                               OnOperationListener<Ciphertext> listener) {
        new Thread(() -> {
            try {
                Ciphertext result = signcrypt(message, pidS, pidR, sensorKey, doctorKey, GPK);
                // 切回主线程回调
                new Handler(Looper.getMainLooper()).post(() -> listener.onSuccess(result));
            } catch (Exception e) {
                new Handler(Looper.getMainLooper()).post(() -> listener.onError(e.getMessage()));
            }
        }).start();
    }

    /**
     * 异步解签密
     */
    public void unsigncryptAsync(Ciphertext ciphertext, SensorKeyPair sensorKey, DoctorKeyPair doctorKey,
                                 OnOperationListener<String> listener) {
        new Thread(() -> {
            try {
                String result = unsigncrypt(ciphertext, sensorKey, doctorKey);
                new Handler(Looper.getMainLooper()).post(() -> listener.onSuccess(result));
            } catch (Exception e) {
                new Handler(Looper.getMainLooper()).post(() -> listener.onError(e.getMessage()));
            }
        }).start();
    }

    /**
     * 异步批量验证
     */
    public void batchVerifyAsync(List<Ciphertext> ciphertexts, List<SensorKeyPair> sensorKeys,
                                 OnOperationListener<Boolean> listener) {
        new Thread(() -> {
            try {
                boolean result = batchVerify(ciphertexts, sensorKeys);
                new Handler(Looper.getMainLooper()).post(() -> listener.onSuccess(result));
            } catch (Exception e) {
                new Handler(Looper.getMainLooper()).post(() -> listener.onError(e.getMessage()));
            }
        }).start();
    }

    /**
     * 异步相等性测试
     */
    public void equalityTestAsync(Ciphertext C, Ciphertext C1, Element td,
                                  OnOperationListener<Boolean> listener) {
        new Thread(() -> {
            try {
                boolean result = equalityTest(C, C1, td);
                new Handler(Looper.getMainLooper()).post(() -> listener.onSuccess(result));
            } catch (Exception e) {
                new Handler(Looper.getMainLooper()).post(() -> listener.onError(e.getMessage()));
            }
        }).start();
    }

    /**
     * 异步异常检测
     */
    public void detectAbnormalAsync(Ciphertext normal, List<Ciphertext> ciphertexts, Element td,
                                    OnOperationListener<List<Ciphertext>> listener) {
        new Thread(() -> {
            try {
                List<Ciphertext> result = detectAbnormal(normal, ciphertexts, td);
                new Handler(Looper.getMainLooper()).post(() -> listener.onSuccess(result));
            } catch (Exception e) {
                new Handler(Looper.getMainLooper()).post(() -> listener.onError(e.getMessage()));
            }
        }).start();
    }

    // ==================== 辅助类和工具方法 ====================
    /**
     * 字节数组转16进制字符串
     */
//    private String bytesToHex(byte[] bytes) {
//        StringBuilder sb = new StringBuilder();
//        for (byte b : bytes) {
//            sb.append(String.format("%02x", b));
//        }
//        return sb.toString();
//    }
//
//    /**
//     * 传感器密钥对实体类
//     */
//    public static class SensorKeyPair {
//        private final String pidS;
//        private final Element xs;
//        private final Element Xs;
//
//        public SensorKeyPair(String pidS, Element xs, Element Xs) {
//            this.pidS = pidS;
//            this.xs = xs;
//            this.Xs = Xs;
//        }
//
//        // Getter 方法
//        public String getPidS() { return pidS; }
//        public Element getxs() { return xs; }
//        public Element getXs() { return Xs; } // 修正：原可能笔误，实际应为 getXs()/getXsPublic()
//    }
//
//    /**
//     * 医生密钥对实体类
//     */
//    public static class DoctorKeyPair {
//        private final String pidR;
//        private final Element xr;
//        private final Element Xr;
//
//        public DoctorKeyPair(String pidR, Element xr, Element Xr) {
//            this.pidR = pidR;
//            this.xr = xr;
//            this.Xr = Xr;
//        }
//
//        // Getter 方法
//        public String getPidR() { return pidR; }
//        public Element getxr() { return xr; }
//        public Element getXr() { return Xr; }
//    }


}
