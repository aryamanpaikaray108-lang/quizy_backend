<?php
/**
 * get_home_data.php — Updated version (Encrypted fields only)
 * - Requires AES encrypted api_key_enc & deviceid_enc
 * - No debug or request logging
 */

header("Content-Type: application/json; charset=UTF-8");
date_default_timezone_set("Asia/Kolkata");

require_once 'config.php';

// DB Config
$host = DB_HOST;
$dbname = DB_NAME;
$user = DB_USER;
$password = DB_PASS;
$valid_api_key = VALID_API_KEY;

// AES decrypt helper
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // Base64 key from config
    $iv = AES_IV;                        // Raw 16-byte IV from config
    $encrypted_data = base64_decode($encrypted_base64);
    if ($encrypted_data === false)
        return '';
    $decrypted = openssl_decrypt($encrypted_data, 'AES-128-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $decrypted !== false ? $decrypted : '';
}

// Read POST data (JSON or form-data)
$rawInput = file_get_contents('php://input');
$input = json_decode($rawInput, true);
if (!is_array($input)) {
    $input = $_POST;
}

// === Require encrypted key/device only ===
if (empty($input['api_key_enc']) || empty($input['deviceid_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key and Device ID required"]);
    exit;
}

// Decrypt
$api_key = aes_decrypt($input['api_key_enc']);
$deviceid = aes_decrypt($input['deviceid_enc']);

// Validate
if ($api_key !== $valid_api_key) {
    http_response_code(401);
    echo json_encode(["status" => "error", "message" => "Invalid API Key"]);
    exit;
}

if (empty($deviceid)) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Device ID required"]);
    exit;
}

// Database connection
$conn = new mysqli($host, $user, $password, $dbname);
if ($conn->connect_error) {
    http_response_code(500);
    echo json_encode(["status" => "error", "message" => "Database connection failed"]);
    exit;
}

// Step 1: Fetch user data
$user_stmt = $conn->prepare(
    "SELECT user_name, user_followers, user_following, user_rts 
     FROM user_data 
     WHERE user_deviceid = ?"
);
$user_stmt->bind_param("s", $deviceid);
$user_stmt->execute();
$user_result = $user_stmt->get_result();

if ($user_result->num_rows === 0) {
    echo json_encode(["status" => "error", "message" => "User not found"]);
    $user_stmt->close();
    $conn->close();
    exit;
}

$user_data = $user_result->fetch_assoc();
$user_stmt->close();

// Step 2: Get rank by RTS
$rts = (int) $user_data['user_rts'];
$rank_stmt = $conn->prepare(
    "SELECT COUNT(*) + 1 AS user_rank 
     FROM user_data 
     WHERE user_rts > ?"
);
$rank_stmt->bind_param("i", $rts);
$rank_stmt->execute();
$rank_result = $rank_stmt->get_result();
$rank_row = $rank_result->fetch_assoc();
$user_rank = $rank_row['user_rank'] ?? null;
$rank_stmt->close();

// Step 3: Fetch links_config
$links_result = $conn->query("SELECT link_key, link_value FROM links_config");
$links = [];
while ($row = $links_result->fetch_assoc()) {
    $links[$row['link_key']] = $row['link_value'];
}
$links_result->close();

// Step 4: Fetch app_config
$app_version = "";
$app_update = "";
$maintenance_mode = false;
$maintenance_time = 0;

$config_stmt = $conn->prepare(
    "SELECT config_key, config_value 
     FROM app_config 
     WHERE config_key IN ('app_version', 'app_update', 'maintenance_mode', 'maintenance_time')"
);
$config_stmt->execute();
$config_result = $config_stmt->get_result();

while ($row = $config_result->fetch_assoc()) {
    switch ($row['config_key']) {
        case 'app_version':
            $app_version = $row['config_value'];
            break;
        case 'app_update':
            $app_update = $row['config_value'];
            break;
        case 'maintenance_mode':
            $maintenance_mode = filter_var($row['config_value'], FILTER_VALIDATE_BOOLEAN);
            break;
        case 'maintenance_time':
            $maintenance_time = (int) $row['config_value'];
            break;
    }
}
$config_stmt->close();

// Final Output
$response = [
    "user_name" => $user_data['user_name'],
    "followers" => (int) $user_data['user_followers'],
    "following" => (int) $user_data['user_following'],
    "rts" => $rts,
    "rank" => $user_rank,
    "links" => $links,
    "app_version" => $app_version,
    "app_update" => $app_update,
    "maintenance_mode" => $maintenance_mode,
    "maintenance_time" => $maintenance_time,
];

echo json_encode($response);
$conn->close();
?>