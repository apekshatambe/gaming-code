<?php

require "db.php";

session_start();

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    http_response_code(405);
    exit("Invalid request");
}

$email = trim($_POST["email"] ?? "");
$password = $_POST["password"] ?? "";

if (empty($email) || empty($password)) {
    exit("Please fill all fields.");
}

$sql = "SELECT id, username, email, password_hash
        FROM users
        WHERE email = ?";

$stmt = $pdo->prepare($sql);
$stmt->execute([$email]);

$user = $stmt->fetch(PDO::FETCH_ASSOC);

if ($user && password_verify(
    $password,
    $user["password_hash"]
)) {
    session_regenerate_id(true);

    $_SESSION["user_id"] = $user["id"];
    $_SESSION["username"] = $user["username"];
    $_SESSION["email"] = $user["email"];

    header("Location: ../homepage/index.html");
    exit();

} else {
    http_response_code(401);
    echo "Invalid email or password.";
}