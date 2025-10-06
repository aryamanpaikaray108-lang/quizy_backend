<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php';

// --- AES decrypt helper ---
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64); // Base64 key from config
    $iv = AES_IV;                        // 16-byte raw IV from config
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

// --- Read POST body (JSON or form) ---
$rawInput = file_get_contents('php://input');
$postData = json_decode($rawInput, true);
if (!is_array($postData)) {
    $postData = $_POST;
}

// === Require encrypted credentials ===
if (empty($postData['api_key_enc']) || empty($postData['deviceid_enc'])) {
    http_response_code(400);
    echo json_encode(["status" => "error", "message" => "Encrypted API Key and Device ID required"]);
    exit;
}

// Decrypt sensitive fields
$api_key = aes_decrypt($postData['api_key_enc']);
$deviceid = aes_decrypt($postData['deviceid_enc']);

// --- Unified response helper ---
function jsonResponse($status, $message, $extra = [])
{
    echo json_encode(array_merge(["status" => $status, "message" => $message], $extra));
    exit;
}

// --- Get client IP ---
function getUserIP()
{
    return $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';
}
$user_ip = getUserIP();

// --- Log headers to file ---
function logHeadersHybrid($deviceid, $ip)
{
    $today = date('Y-m-d');
    $dir = __DIR__ . '/logs/headers/' . $today . '/';
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $safeDev = preg_replace('/[^A-Za-z0-9_\-]/', '_', $deviceid ?: 'unknown');
    $file = $dir . 'device_' . $safeDev . '.log';
    $entry = "---- " . date('Y-m-d H:i:s') . " | IP: $ip ----\n";
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            $entry .= "$k: $v\n";
        }
    } else {
        foreach ($_SERVER as $k => $v) {
            if (strpos($k, 'HTTP_') === 0) {
                $entry .= "$k: $v\n";
            }
        }
    }
    $entry .= "------------------------------\n";
    file_put_contents($file, $entry, FILE_APPEND);
}
logHeadersHybrid($deviceid, $user_ip);

// --- Validation ---
if ($api_key !== VALID_API_KEY) {
    http_response_code(401);
    jsonResponse("error", "Invalid API key");
}
if (empty($deviceid)) {
    http_response_code(400);
    jsonResponse("error", "Missing device ID");
}

// --- DB Connection ---
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    http_response_code(500);
    jsonResponse("error", "DB connection failed");
}

// --- Check blocked IP ---
$cb = $conn->prepare("SELECT 1 FROM blocked_ips WHERE ip_address=?");
$cb->bind_param("s", $user_ip);
$cb->execute();
$cb->store_result();
if ($cb->num_rows > 0) {
    $log = $conn->prepare("INSERT INTO failed_attempts(ip_address,reason) VALUES(?, 'Blocked IP tried to register')");
    $log->bind_param("s", $user_ip);
    $log->execute();
    $log->close();
    http_response_code(403);
    jsonResponse("error", "Access denied. Your IP is blocked.");
}
$cb->close();

// --- Already registered? ---
$chk = $conn->prepare("SELECT 1 FROM user_data WHERE user_deviceid=?");
$chk->bind_param("s", $deviceid);
$chk->execute();
$chk->store_result();
if ($chk->num_rows > 0) {
    $chk->close();
    $conn->close();
    jsonResponse("exists", "Device already registered.");
}
$chk->close();

// --- Signup config ---
$signup_point = $signup_bonus = 0;
$res = $conn->query("SELECT config_key, config_value FROM app_config WHERE config_key IN ('signup_point','signup_bonuspoints')");
while ($r = $res->fetch_assoc()) {
    if ($r['config_key'] == 'signup_point') {
        $signup_point = (float) $r['config_value'];
    }
    if ($r['config_key'] == 'signup_bonuspoints') {
        $signup_bonus = (float) $r['config_value'];
    }
}
$res->close();

// --- Unique username function ---
function uniqueUsername($conn, $retry = 5)
{
    while ($retry--) {
        $u = 'User' . rand(100000, 999999);
        $c = $conn->prepare("SELECT 1 FROM user_data WHERE user_name=?");
        $c->bind_param("s", $u);
        $c->execute();
        $c->store_result();
        if ($c->num_rows == 0) {
            $c->close();
            return $u;
        }
        $c->close();
    }
    return null;
}

// --- Insert new user with retries ---
for ($try = 0; $try < 3; $try++) {
    $uname = uniqueUsername($conn);
    if (!$uname) {
        jsonResponse("error", "Username generation failed.");
    }

    $conn->begin_transaction();
    try {
        $ins = $conn->prepare("INSERT INTO user_data (user_deviceid, user_name, user_credits, user_bonuspoints, user_ip) VALUES (?, ?, ?, ?, ?)");
        $ins->bind_param("ssdds", $deviceid, $uname, $signup_point, $signup_bonus, $user_ip);
        $ins->execute();
        $ins->close();

        $msg = json_encode(["Welcome to Moodzy Quiz!\nYour account has been created successfully."]);
        $ntf = $conn->prepare("INSERT INTO notifications(user_deviceid, notifications) VALUES (?, ?)");
        $ntf->bind_param("ss", $deviceid, $msg);
        $ntf->execute();
        $ntf->close();

        $conn->commit();
        $conn->close();
        jsonResponse("success", "Registration successful", [
            "username" => $uname,
            "points" => $signup_point,
            "bonus" => $signup_bonus
        ]);

    } catch (mysqli_sql_exception $e) {
        $conn->rollback();
        if (str_contains($e->getMessage(), 'Duplicate entry') && str_contains($e->getMessage(), 'user_name')) {
            continue; // retry if username collision
        }
        $conn->close();
        jsonResponse("error", "DB error: " . $e->getMessage());
    }
}

$conn->close();
jsonResponse("error", "Registration failed after retries.");
?>