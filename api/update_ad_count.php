<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once "config.php";

$response = ['message' => 'failed'];

// AES decrypt helper
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // from config.php
    $iv = AES_IV;                        // 16-byte string from config.php
    $encrypted_data = base64_decode($encrypted_base64);
    if ($encrypted_data === false)
        return '';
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
    // --- Read input from JSON or POST ---
    $rawInput = file_get_contents('php://input');
    $input = json_decode($rawInput, true);
    if (!is_array($input)) {
        $input = $_POST;
    }

    // === Require encrypted credentials ===
    if (empty($input['api_key_enc']) || empty($input['deviceid_enc'])) {
        throw new Exception("Encrypted API Key and Device ID required.");
    }

    // Decrypt values
    $apiKey = aes_decrypt($input['api_key_enc']);
    $deviceid = aes_decrypt($input['deviceid_enc']);

    // ad_type is expected in plain text (admob/unity)
    $ad_type = strtolower(trim($input['ad_type'] ?? ''));

    // Validate data
    if ($apiKey !== VALID_API_KEY || empty($deviceid) || !in_array($ad_type, ['admob', 'unity'])) {
        throw new Exception("Unauthorized or invalid parameters.");
    }

    $date = date("Y-m-d");

    // Connect to DB
    $pdo = new PDO("mysql:host=" . DB_HOST . ";dbname=" . DB_NAME, DB_USER, DB_PASS);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // ✅ Check if device ID exists in user_data table
    $checkUser = $pdo->prepare("SELECT user_deviceid FROM user_data WHERE user_deviceid = :dev");
    $checkUser->execute([':dev' => $deviceid]);
    if ($checkUser->rowCount() === 0) {
        throw new Exception("Device ID not registered.");
    }

    // Check for existing row in ad_watch_counts
    $stmt = $pdo->prepare("SELECT * FROM ad_watch_counts WHERE user_deviceid = :dev AND date = :dt");
    $stmt->execute([':dev' => $deviceid, ':dt' => $date]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$row) {
        // Insert new record with correct initial counts
        $admob = ($ad_type === 'admob') ? 1 : 0;
        $unity = ($ad_type === 'unity') ? 1 : 0;

        $insert = $pdo->prepare("
            INSERT INTO ad_watch_counts (user_deviceid, date, admob_ad_count, unity_ad_count)
            VALUES (:dev, :dt, :admob, :unity)
        ");
        $insert->execute([
            ':dev' => $deviceid,
            ':dt' => $date,
            ':admob' => $admob,
            ':unity' => $unity
        ]);
    } else {
        // Update existing record
        if ($ad_type === 'admob') {
            $update = $pdo->prepare("
                UPDATE ad_watch_counts 
                SET admob_ad_count = admob_ad_count + 1 
                WHERE user_deviceid = :dev AND date = :dt
            ");
        } else {
            $update = $pdo->prepare("
                UPDATE ad_watch_counts 
                SET unity_ad_count = unity_ad_count + 1 
                WHERE user_deviceid = :dev AND date = :dt
            ");
        }
        $update->execute([':dev' => $deviceid, ':dt' => $date]);
    }

    // Fetch updated counts
    $stmt = $pdo->prepare("
        SELECT admob_ad_count, unity_ad_count 
        FROM ad_watch_counts 
        WHERE user_deviceid = :dev AND date = :dt
    ");
    $stmt->execute([':dev' => $deviceid, ':dt' => $date]);
    $updated = $stmt->fetch(PDO::FETCH_ASSOC);

    $response = [
        'message' => 'success',
        'admob_ad_count' => (int) $updated['admob_ad_count'],
        'unity_ad_count' => (int) $updated['unity_ad_count']
    ];

} catch (Exception $e) {
    $response['error'] = $e->getMessage();
}

echo json_encode($response);
?>