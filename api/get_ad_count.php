<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once "config.php";

$response = ['message' => 'failed'];

// AES decrypt helper
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // Base64 key from config.php
    $iv = AES_IV;                        // Raw 16-byte IV string from config.php
    $encrypted_data = base64_decode($encrypted_base64);
    if ($encrypted_data === false) {
        return '';
    }
    $decrypted = openssl_decrypt(
        $encrypted_data,
        'AES-128-CBC',
        $key,
        OPENSSL_RAW_DATA,
        $iv
    );
    return $decrypted !== false ? $decrypted : '';
}

try {
    // --- Read input (JSON or POST) ---
    $rawInput = file_get_contents('php://input');
    $input = json_decode($rawInput, true);
    if (!is_array($input)) {
        $input = $_POST;
    }

    // === Encrypted fields required ===
    if (empty($input['api_key_enc']) || empty($input['deviceid_enc'])) {
        throw new Exception("Encrypted API Key and Device ID required.");
    }

    // Decrypt
    $apiKey = aes_decrypt($input['api_key_enc']);
    $deviceid = aes_decrypt($input['deviceid_enc']);

    // Validation
    if ($apiKey !== VALID_API_KEY) {
        throw new Exception("Invalid API Key.");
    }
    if (empty($deviceid)) {
        throw new Exception("Missing or invalid Device ID.");
    }

    $date = date("Y-m-d");

    // DB connect
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME,
        DB_USER,
        DB_PASS
    );
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // Check if device ID exists
    $checkUser = $pdo->prepare(
        "SELECT user_deviceid FROM user_data WHERE user_deviceid = :dev"
    );
    $checkUser->execute([':dev' => $deviceid]);
    if ($checkUser->rowCount() === 0) {
        throw new Exception("Device ID not registered.");
    }

    // Check if record already exists
    $stmt = $pdo->prepare(
        "SELECT admob_ad_count, unity_ad_count 
         FROM ad_watch_counts 
         WHERE user_deviceid = :dev AND date = :dt"
    );
    $stmt->execute([':dev' => $deviceid, ':dt' => $date]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$row) {
        // Insert a new zero-count row
        $insert = $pdo->prepare(
            "INSERT INTO ad_watch_counts (user_deviceid, date, admob_ad_count, unity_ad_count) 
             VALUES (:dev, :dt, 0, 0)"
        );
        $insert->execute([':dev' => $deviceid, ':dt' => $date]);
        $admob = 0;
        $unity = 0;
    } else {
        $admob = (int) $row['admob_ad_count'];
        $unity = (int) $row['unity_ad_count'];
    }

    // Success response
    $response = [
        'message' => 'success',
        'admob_ad_count' => $admob,
        'unity_ad_count' => $unity
    ];

} catch (Exception $e) {
    $response['error'] = $e->getMessage();
}

echo json_encode($response);
