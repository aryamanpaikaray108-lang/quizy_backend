<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php';

// === AES decrypt helper ===
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // 16-byte key in Base64 from config.php
    $iv = AES_IV;                        // Raw 16-byte IV from config.php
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

// --- Read input from JSON or POST ---
$rawInput = file_get_contents('php://input');
$postData = json_decode($rawInput, true);
if (!is_array($postData)) {
    $postData = $_POST;
}

// === Require encrypted API key only ===
if (empty($postData['api_key_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key required"]);
    exit;
}

// Decrypt API key
$api_key = aes_decrypt($postData['api_key_enc']);

// Validate API key
if ($api_key !== VALID_API_KEY) {
    http_response_code(401);
    echo json_encode([
        "status" => "error",
        "message" => "Invalid API Key"
    ]);
    exit;
}

// DB connect
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    http_response_code(500);
    echo json_encode([
        "status" => "error",
        "message" => "Database connection failed"
    ]);
    exit;
}

// Default values
$quiz_reward = 0;
$contest_reward = 0;
$contest_interval = 0;
$min_rts = 0;
$admob_ad_cap = 0;
$admob_adid = "";
$unity_adid = "";
$ad_type = "";

// Query config values
$sql = "SELECT config_key, config_value 
        FROM app_config 
        WHERE config_key IN (
            'quiz_reward', 'contest_reward', 'contest_interval',
            'admob_adid', 'unity_adid', 'ad_type',
            'min_rts', 'admob_ad_cap'
        )";
$result = $conn->query($sql);

if ($result) {
    while ($row = $result->fetch_assoc()) {
        switch ($row['config_key']) {
            case 'quiz_reward':
                $quiz_reward = floatval($row['config_value']);
                break;
            case 'contest_reward':
                $contest_reward = floatval($row['config_value']);
                break;
            case 'contest_interval':
                $contest_interval = intval($row['config_value']);
                break;
            case 'min_rts':
                $min_rts = intval($row['config_value']);
                break;
            case 'admob_ad_cap':
                $admob_ad_cap = intval($row['config_value']);
                break;
            case 'admob_adid':
                $admob_adid = $row['config_value'];
                break;
            case 'unity_adid':
                $unity_adid = $row['config_value'];
                break;
            case 'ad_type':
                $ad_type = $row['config_value'];
                break;
        }
    }
    $result->close();
}

// Output JSON
echo json_encode([
    "status" => "success",
    "message" => "Reward values fetched successfully",
    "formatted_quiz_reward" => number_format($quiz_reward, 2),
    "formatted_contest_reward" => number_format($contest_reward, 2),
    "quiz_reward" => $quiz_reward,
    "contest_reward" => $contest_reward,
    "contest_interval" => $contest_interval,
    "ad_type" => $ad_type,
    "admob_adid" => $admob_adid,
    "unity_adid" => $unity_adid,
    "min_rts" => $min_rts,
    "admob_ad_cap" => $admob_ad_cap
]);

$conn->close();
?>