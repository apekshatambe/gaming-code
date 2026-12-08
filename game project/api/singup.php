<?php

require "db.php";

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    http_response_code(405);
    exit("Invalid request.");
}

$username = trim($_POST["username"] ?? "");
$email = trim($_POST["email"] ?? "");
$password = $_POST["password"] ?? "";
$confirmPassword = $_POST["confirm_password"] ?? "";

// Validate user information
if (
    strlen($username) < 3 ||
    strlen($username) > 50 ||
    strlen($email) > 255 ||
    !filter_var($email, FILTER_VALIDATE_EMAIL)
) {
    exit("Invalid username or email.");
}

if (strlen($password) < 8 || strlen($password) > 72) {
    exit("Password must be between 8 and 72 bytes.");
}

if ($password !== $confirmPassword) {
    exit("Passwords do not match.");
}

// Check if account already exists
$sql = "SELECT id FROM users
        WHERE email = ? OR username = ?";

$stmt = $pdo->prepare($sql);
$stmt->execute([$email, $username]);

if ($stmt->fetch()) {
    exit("Email or username already registered.");
}

// Hash the password
$passwordHash = password_hash(
    $password,
    PASSWORD_DEFAULT
);

try {
    $pdo->beginTransaction();

    // Create user account
    $sql = "INSERT INTO users
            (username, email, password_hash)
            VALUES (?, ?, ?)";

    $stmt = $pdo->prepare($sql);

    $stmt->execute([
        $username,
        $email,
        $passwordHash
    ]);

    $userId = $pdo->lastInsertId();

    // Initialize player progress
    $stmt = $pdo->prepare(
        "INSERT INTO user_progress (user_id)
         VALUES (?)"
    );

    $stmt->execute([$userId]);

    $pdo->commit();

    // Redirect to login page
    header("Location: ../login.html");
    exit();

} catch (PDOException $e) {

    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }

    http_response_code(400);
    exit("Unable to create account.");
}
