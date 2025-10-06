<?php
header('Content-Type: application/json');
date_default_timezone_set("Asia/Kolkata");
require_once 'config.php'; // MUST define AES_KEY_BASE64, AES_IV, VALID_API_KEY, DB credentials

// ===== Debug Logger =====
function logDebug($msg)
{
    $today = date('Y-m-d');
    $dir = __DIR__ . "/logs/debug/{$today}/";
    if (!is_dir($dir)) {
        mkdir($dir, 0755, true);
    }
    $file = $dir . "debug.log";
    $entry = "[" . date('Y-m-d H:i:s') . "] " . $msg . PHP_EOL;
    file_put_contents($file, $entry, FILE_APPEND);
}

// ===== AES Decryption =====
function aes_decrypt($encrypted_base64)
{
    $key = base64_decode(AES_KEY_BASE64);
    $iv = AES_IV;
    $encrypted_data = base64_decode($encrypted_base64);
    if ($encrypted_data === false)
        return '';
    $decrypted = openssl_decrypt($encrypted_data, 'AES-128-CBC', $key, OPENSSL_RAW_DATA, $iv);
    return $decrypted !== false ? $decrypted : '';
}

// ===== JSON Response =====
function jsonResponse($status, $message, $extra = [])
{
    logDebug("Response: status={$status}, message={$message}");
    echo json_encode(array_merge(["status" => $status, "message" => $message], $extra));
    exit;
}

// ===== Get Client IP =====
function getUserIP()
{
    return $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';
}

// ===== Log Headers =====
function logHeadersHybrid($deviceid, $ip)
{
    $today = date('Y-m-d');
    $dir = __DIR__ . "/logs/headers/{$today}/";
    if (!is_dir($dir)) {
        mkdir($dir, 0755, true);
    }
    $safeDev = preg_replace('/[^A-Za-z0-9_\-]/', '_', $deviceid ?: 'unknown');
    $file = $dir . "device_" . $safeDev . ".log";
    $entry = "---- " . date('Y-m-d H:i:s') . " | IP: $ip ----\n";
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            $entry .= "$k: $v\n";
        }
    } else {
        foreach ($_SERVER as $k => $v) {
            if (strpos($k, 'HTTP_') === 0)
                $entry .= "$k: $v\n";
        }
    }
    $entry .= "------------------------------\n";
    file_put_contents($file, $entry, FILE_APPEND);
}

// ===== STEP 1: Read Input =====
$rawInput = file_get_contents('php://input');
logDebug("RAW POST BODY: " . $rawInput);
$postData = json_decode($rawInput, true);
if (!is_array($postData))
    $postData = $_POST;
logDebug("POST KEYS: " . implode(", ", array_keys($postData)));

// ===== STEP 2: Validate encrypted fields =====
if (empty($postData['api_key_enc']) || empty($postData['deviceid_enc'])) {
    logDebug("ERROR: Missing encrypted fields");
    http_response_code(400);
    jsonResponse("error", "Encrypted API Key and Device ID required");
}

// ===== STEP 3: Decrypt =====
$api_key = aes_decrypt($postData['api_key_enc']);
$deviceid = aes_decrypt($postData['deviceid_enc']);
logDebug("DECRYPTED API KEY: " . $api_key);
logDebug("DECRYPTED DEVICE ID: " . $deviceid);

$user_ip = getUserIP();
logDebug("USER IP: " . $user_ip);
logHeadersHybrid($deviceid, $user_ip);

// ===== STEP 4: Validation =====
if ($api_key !== VALID_API_KEY) {
    logDebug("ERROR: Invalid API key");
    http_response_code(401);
    jsonResponse("error", "Invalid API key");
}
if (empty($deviceid)) {
    logDebug("ERROR: Missing Device ID after decryption");
    http_response_code(400);
    jsonResponse("error", "Missing device ID");
}

// ===== STEP 5: DB Connection =====
$conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
if ($conn->connect_error) {
    logDebug("ERROR: DB connection failed: " . $conn->connect_error);
    http_response_code(500);
    jsonResponse("error", "DB connection failed");
}

// ===== STEP 6: Blocked IP check =====
$cb = $conn->prepare("SELECT 1 FROM blocked_ips WHERE ip_address=?");
$cb->bind_param("s", $user_ip);
$cb->execute();
$cb->store_result();
if ($cb->num_rows > 0) {
    logDebug("ERROR: Blocked IP attempted register: " . $user_ip);
    $cb->close();
    $conn->close();
    http_response_code(403);
    jsonResponse("error", "Access denied. Your IP is blocked.");
}
$cb->close();

// ===== STEP 7: Existing device check =====
$chk = $conn->prepare("SELECT 1 FROM user_data WHERE user_deviceid=?");
$chk->bind_param("s", $deviceid);
$chk->execute();
$chk->store_result();
if ($chk->num_rows > 0) {
    logDebug("Device already registered: " . $deviceid);
    $chk->close();
    $conn->close();
    jsonResponse("exists", "Device already registered.");
}
$chk->close();

// ===== STEP 8: Signup config =====
$signup_point = $signup_bonus = 0;
$res = $conn->query("SELECT config_key, config_value FROM app_config 
                    WHERE config_key IN ('signup_point','signup_bonuspoints')");
while ($r = $res->fetch_assoc()) {
    if ($r['config_key'] == 'signup_point')
        $signup_point = (float) $r['config_value'];
    if ($r['config_key'] == 'signup_bonuspoints')
        $signup_bonus = (float) $r['config_value'];
}
$res->close();
logDebug("Signup config: points={$signup_point}, bonus={$signup_bonus}");

// ===== STEP 9: Unique username generator =====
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

// ===== STEP 10: Insert new user =====
for ($try = 0; $try < 3; $try++) {
    $uname = uniqueUsername($conn);
    if (!$uname) {
        logDebug("ERROR: Username generation failed");
        jsonResponse("error", "Username generation failed.");
    }

    $conn->begin_transaction();
    try {
        $ins = $conn->prepare("INSERT INTO user_data 
            (user_deviceid, user_name, user_credits, user_bonuspoints, user_ip) 
            VALUES (?, ?, ?, ?, ?)");
        $ins->bind_param("ssdds", $deviceid, $uname, $signup_point, $signup_bonus, $user_ip);
        $ins->execute();
        $ins->close();

        $msg = json_encode(["Welcome to Moodzy Quiz!\nYour account has been created successfully."]);
        $ntf = $conn->prepare("INSERT INTO notifications(user_deviceid, notifications) VALUES (?, ?)");
        $ntf->bind_param("ss", $deviceid, $msg);
        $ntf->execute();
        $ntf->close();

        $conn->commit();
        logDebug("SUCCESS: Registered user={$uname}, deviceid={$deviceid}");
        $conn->close();
        jsonResponse("success", "Registration successful", [
            "username" => $uname,
            "points" => $signup_point,
            "bonus" => $signup_bonus
        ]);
    } catch (mysqli_sql_exception $e) {
        $conn->rollback();
        logDebug("DB ERROR: " . $e->getMessage());
        if (
            strpos($e->getMessage(), 'Duplicate entry') !== false &&
            strpos($e->getMessage(), 'user_name') !== false
        ) {
            continue; // retry username
        }
        $conn->close();
        jsonResponse("error", "DB error: " . $e->getMessage());
    }
}

$conn->close();
jsonResponse("error", "Registration failed after retries.");
