<?php
// config.php
date_default_timezone_set("Asia/Kolkata");

define('DB_HOST', 'localhost');
define('DB_NAME', 'moodzy_quizy_database');
define('DB_USER', 'root');
define('DB_PASS', 'QuizyDB@!');

// Your valid API key (plaintext for comparison after decryption)
define('VALID_API_KEY', '9b5e35a1-4d20-427d-97f3-83c17499a7c2');

// AES key and IV for decryption base64-encoded & static IV string
define('AES_KEY_BASE64', 'MDEyMzQ1Njc4OUFCQ0RFRg=='); // matches Java
define('AES_IV', '1234567890abcdef'); // same as Java, 16 bytes
?>