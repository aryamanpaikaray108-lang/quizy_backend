<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php';

// === AES Decrypt Helper ===
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // from config.php
    $iv = AES_IV;                        // raw 16-byte string from config.php
    $encrypted_data = base64_decode($encrypted_base64);
    if ($encrypted_data === false)
        return '';
    $decrypted = openssl_decrypt($encrypted_data, 'AES-128-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $decrypted !== false ? $decrypted : '';
}

// --- Read input data (JSON or POST) ---
$rawInput = file_get_contents("php://input");
$contentType = $_SERVER["CONTENT_TYPE"] ?? "";
$postData = (stripos($contentType, "application/json") !== false)
    ? (json_decode($rawInput, true) ?? [])
    : $_POST;

// === Require encrypted API key and device ID ===
if (empty($postData['api_key_enc']) || empty($postData['deviceid_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key and Device ID required"]);
    exit;
}

// Decrypt
$api_key = aes_decrypt($postData['api_key_enc']);
$deviceid = aes_decrypt($postData['deviceid_enc']);

// VALIDATION
if ($api_key !== VALID_API_KEY) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Invalid API Key"]);
    exit;
}

if (empty($deviceid)) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Missing device ID"]);
    exit;
}

// Format credits helper
function formatCredit($amount)
{
    if ($amount >= 1000) {
        $formatted = $amount / 1000;
        return number_format($formatted, ($formatted * 10) % 10 === 0 ? 0 : 2) . "K";
    }
    return number_format($amount, (is_float($amount) ? 2 : 0));
}

// DB connect
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "DB connection failed"]);
    exit;
}

// Fetch credits
$stmt = $conn->prepare("SELECT user_credits, quiz_credit, contest_credit FROM user_data WHERE user_deviceid = ?");
$stmt->bind_param("s", $deviceid);
$stmt->execute();
$result = $stmt->get_result();

if ($row = $result->fetch_assoc()) {
    $user_credits = floatval($row['user_credits']);
    $quiz_credit = floatval($row['quiz_credit']);
    $contest_credit = floatval($row['contest_credit']);
    $total_credit = $user_credits + $quiz_credit + $contest_credit;

    echo json_encode([
        "status" => "success",
        "message" => "Credits fetched",
        "user_credits" => formatCredit($user_credits),
        "quiz_credits" => formatCredit($quiz_credit),
        "contest_credits" => formatCredit($contest_credit),
        "total_credits" => $total_credit,
        "formatted_total_credits" => formatCredit($total_credit)
    ]);
} else {
    echo json_encode(["status" => "error", "message" => "User not found"]);
}

$stmt->close();
$conn->close();
?>