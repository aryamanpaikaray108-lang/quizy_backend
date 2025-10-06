<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php';

// === AES Decrypt helper ===
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // 16-byte Base64 string from config.php
    $iv = AES_IV;                        // 16-byte ASCII string from config.php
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

// --- Require encrypted fields only ---
if (empty($postData['api_key_enc']) || empty($postData['deviceid_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key and Device ID required"]);
    exit;
}

// Decrypt credentials
$api_key = aes_decrypt($postData['api_key_enc']);
$deviceid = aes_decrypt($postData['deviceid_enc']);

// --- Validation ---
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

// Connect DB
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "DB connection failed"]);
    exit;
}

// Fetch withdrawal history
$stmt = $conn->prepare("SELECT transaction_id, redeem_id, redeem_method, sim_circle, date_time, amount, closing_balance, status FROM withdraw WHERE user_deviceid = ? ORDER BY sl DESC");
$stmt->bind_param("s", $deviceid);
$stmt->execute();
$result = $stmt->get_result();

$transactions = [];
while ($row = $result->fetch_assoc()) {
    $dateTime = new DateTime($row['date_time']);

    $transactions[] = [
        "transaction_id" => $row['transaction_id'],
        "redeem_id" => $row['redeem_id'],
        "redeem_method" => $row['redeem_method'],
        "sim_circle" => $row['sim_circle'],
        "date" => $dateTime->format('Y-m-d'),
        "time" => $dateTime->format('H:i:s'),
        "amount" => number_format((float) $row['amount'], 2),
        "closing_balance" => number_format((float) $row['closing_balance'], 2),
        "status" => $row['status']
    ];
}

echo json_encode([
    "status" => "success",
    "message" => "Withdraw transactions fetched",
    "transactions" => $transactions
]);

$stmt->close();
$conn->close();
?>