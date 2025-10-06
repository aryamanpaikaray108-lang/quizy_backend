<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php';

// === AES decrypt helper ===
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // From config.php
    $iv = AES_IV;                        // Raw 16-byte string from config.php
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

// --- Read input from JSON or POST ---
$rawInput = file_get_contents('php://input');
$input = json_decode($rawInput, true);
if (!is_array($input)) {
    $input = $_POST;
}

// --- Require encrypted values only ---
if (empty($input['api_key_enc']) || empty($input['deviceid_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key and Device ID required"]);
    exit;
}

// Decrypt credentials
$api_key = aes_decrypt($input['api_key_enc']);
$deviceid = aes_decrypt($input['deviceid_enc']);

// --- Validate ---
if ($api_key !== VALID_API_KEY) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Invalid API Key"]);
    exit;
}
if (empty($deviceid)) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Missing Device ID"]);
    exit;
}

// === Formatters ===
function formatCredits($amount)
{
    return ($amount >= 1000)
        ? number_format($amount / 1000, 2) . "K"
        : number_format($amount, 2);
}

function formatReadable($value)
{
    return number_format($value, 2, '.', ',');
}

// === DB Connect ===
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "DB connection failed"]);
    exit;
}

// === Fetch wallet data ===
$stmt = $conn->prepare("
    SELECT user_points, user_bonuspoints, user_credits, quiz_credit, contest_credit
    FROM user_data WHERE user_deviceid = ?
");
$stmt->bind_param("s", $deviceid);
$stmt->execute();
$result = $stmt->get_result();

if (!$row = $result->fetch_assoc()) {
    echo json_encode(["status" => "error", "message" => "User not found"]);
    $stmt->close();
    $conn->close();
    exit;
}

// Raw values
$user_points = (float) $row['user_points'];
$user_bonuspoints = (float) $row['user_bonuspoints'];
$user_credits = (int) $row['user_credits'];
$quiz_credits = (int) $row['quiz_credit'];
$contest_credits = (int) $row['contest_credit'];

// Totals
$total_points = $user_points + $user_bonuspoints;
$total_credits = $user_credits + $quiz_credits + $contest_credits;

// === Config values ===
$min_withdraw = 0;
$withdrawal_enabled = false;
$support_email = "";

$config_query = "
    SELECT config_key, config_value FROM app_config
    WHERE config_key IN ('min_withdraw_amount', 'withdrawal_enabled', 'support_email')
";

if ($cfgResult = $conn->query($config_query)) {
    while ($cfg = $cfgResult->fetch_assoc()) {
        if ($cfg['config_key'] === 'min_withdraw_amount') {
            $min_withdraw = (int) $cfg['config_value'];
        } elseif ($cfg['config_key'] === 'withdrawal_enabled') {
            $withdrawal_enabled = strtolower($cfg['config_value']) === 'true';
        } elseif ($cfg['config_key'] === 'support_email') {
            $support_email = $cfg['config_value'];
        }
    }
    $cfgResult->close();
}

// === Final response ===
echo json_encode([
    "status" => "success",
    "message" => "Wallet data fetched",
    "min_withdraw_amount" => $min_withdraw,
    "withdrawal_enabled" => $withdrawal_enabled,
    "support_email" => $support_email,

    // Raw values
    "user_points" => $user_points,
    "user_bonuspoints" => $user_bonuspoints,
    "total_points" => $total_points,

    // Formatted values
    "formatted_user_points" => formatReadable($user_points),
    "formatted_user_bonuspoints" => formatReadable($user_bonuspoints),
    "formatted_total_points" => formatReadable($total_points),

    "credits" => [
        "user_credits" => $user_credits,
        "quiz_credits" => $quiz_credits,
        "contest_credits" => $contest_credits,
        "total_credits" => $total_credits,

        "formatted_user_credits" => formatCredits($user_credits),
        "formatted_quiz_credits" => formatCredits($quiz_credits),
        "formatted_contest_credits" => formatCredits($contest_credits),
        "formatted_total_credits" => formatCredits($total_credits)
    ]
]);

$stmt->close();
$conn->close();
?>