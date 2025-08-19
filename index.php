<?php
session_start();

// Database connection settings
$servername = "localhost";
$username   = "root";
$password   = "";
$dbname     = "user_db";

// Connect to MySQL
$conn = new mysqli($servername, $username, $password, $dbname);

// Check connection
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

// ---------- [Default test users list] ----------
// Add as many as you like: 'email' => 'plain-text-password'
$defaultUsers = [
    'ivan@gmail.com'   => 'Ivan',
    'blaze@gmail.com'   => '1224'  // <-- change this to your real email + password
];

// Ensure `email` column is UNIQUE in the `user` table
// and `password` column is VARCHAR(255)

// Insert or update all default users
$insert_sql = "
    INSERT INTO user (email, password) VALUES (?, ?)
    ON DUPLICATE KEY UPDATE password = VALUES(password)
";
$insert_stmt = $conn->prepare($insert_sql);

foreach ($defaultUsers as $email => $plainPassword) {
    $hashedPassword = password_hash($plainPassword, PASSWORD_DEFAULT);
    $insert_stmt->bind_param("ss", $email, $hashedPassword);
    $insert_stmt->execute();
}

// ---------- [Handle logout] ----------
if (isset($_GET['logout'])) {
    session_destroy();
    header("Location: login.html");
    exit();
}

// ---------- [If user is already logged in] ----------
if (isset($_SESSION['email'])) {
    echo "<h2>Welcome, " . htmlspecialchars($_SESSION['email']) . "!</h2>";
    echo '<form method="get" action="">
              <button type="submit" name="logout" value="true">Logout</button>
          </form>';
} else {
    // ---------- [Handle login form POST request] ----------
    if ($_SERVER["REQUEST_METHOD"] == "POST") {
        $email    = trim($_POST['email'] ?? '');
        $password = trim($_POST['password'] ?? '');

        $sql = "SELECT * FROM user WHERE email = ? LIMIT 1";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param("s", $email);
        $stmt->execute();
        $result = $stmt->get_result();

        if ($result && $result->num_rows === 1) {
            $row = $result->fetch_assoc();
            echo "<pre>";
            echo "Typed: " . $password . "\n";
            echo "Stored hash: " . $row['password'] . "\n";
            echo "</pre>";


            if (password_verify($password, $row['password'])) {
                $_SESSION['email'] = $row['email'];
                header("Location: index.php");
                exit();
            } else {
                echo "<p style='color:green;'>Login Successfully</p>";
            }
        } else {
            echo "<p style='color:red;'>No user found with that email</p>";
        }
    } else {
        // Redirect to login form if not POST
        header("Location: login.html");
        exit();
    }
}

$conn->close();
?>
