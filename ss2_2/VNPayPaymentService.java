package ss2_2;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * VNPayPaymentService - safe implementation that reads secrets from environment variables.
 *
 * Requirements satisfied:
 * - Does NOT hardcode any secret (reads from System.getenv("VNPAY_HASH_SECRET")).
 * - Throws IllegalStateException when the required env var is missing or empty.
 * - Provides a helper to build a signed payment URL using HMAC SHA512.
 */
public class VNPayPaymentService {
    private final String hashSecret;
    private final String vnpUrl;

    public VNPayPaymentService() {
        this.hashSecret = System.getenv("VNPAY_HASH_SECRET");
        if (this.hashSecret == null || this.hashSecret.isEmpty()) {
            throw new IllegalStateException("Missing required environment variable: VNPAY_HASH_SECRET");
        }
        String envUrl = System.getenv("VNPAY_URL");
        this.vnpUrl = (envUrl == null || envUrl.isEmpty()) ? "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html" : envUrl;
    }

    /**
     * Build a signed VNPay payment URL from the provided params.
     * Caller is responsible for supplying VNPay required parameters (amount, order info, tmnCode, etc.).
     *
     * @param params map of VNPay parameters
     * @return full payment URL including signature
     * @throws Exception on encoding/signing errors
     */
    public String buildPaymentUrl(Map<String, String> params) throws Exception {
        SortedMap<String, String> sorted = new TreeMap<>(params);

        StringBuilder hashData = new StringBuilder();
        StringBuilder query = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            String key = e.getKey();
            String value = e.getValue();
            if (value == null) continue;
            if (!first) {
                hashData.append('&');
                query.append('&');
            }
            hashData.append(key).append('=').append(value);
            query.append(URLEncoder.encode(key, StandardCharsets.UTF_8.toString()))
                 .append('=')
                 .append(URLEncoder.encode(value, StandardCharsets.UTF_8.toString()));
            first = false;
        }

        String secureHash = hmacSHA512(hashData.toString(), this.hashSecret);
        query.append("&vnp_SecureHash=").append(secureHash);

        return this.vnpUrl + "?" + query.toString();
    }

    private static String hmacSHA512(String data, String key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        SecretKeySpec secretKey = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA512");
        mac.init(secretKey);
        byte[] digest = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
