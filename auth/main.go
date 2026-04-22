package main

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt"
	"github.com/pquerna/otp/totp"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"

	_ "github.com/lib/pq"
)

type Account struct {
    Username   string
    Password   string // hashed password
    TOTPSecret string
}

var (
    db        *sql.DB
    jwtSecret = "secret" // In production, load this from an environment variable.
)

func initDB() error {
    config := struct {
        DBHost     string
        DBPort     string
        DBUser     string
        DBPassword string
        DBName     string
    }{
        DBHost:     "postgres-auth",
        DBPort:     "5432",
        DBUser:   "postgres",
        DBName:    "accounts",
        DBPassword: "postgres",
    }
        
    // Replace with your own PostgreSQL connection string.
    connStr := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
    config.DBHost, config.DBPort, config.DBUser, config.DBPassword, config.DBName)
    var err error
    db, err = sql.Open("postgres", connStr)
    if err != nil {
        return err
    }

    // ensure the connection is alive
    if err = db.Ping(); err != nil {
        return err
    }

    // Create accounts table if not exists.
    createTable := `
    CREATE TABLE IF NOT EXISTS accounts (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL,
        totp_secret TEXT NOT NULL
    );`
    _, err = db.Exec(createTable)
    return err
}

// register creates a new account, generates a TOTP secret & returns a QR code.
func register(c *gin.Context) {
    var req struct {
        Username string `json:"username"`
        Password string `json:"password"`
    }

    if err := c.ShouldBindJSON(&req); err != nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
        return
    }

    // Check if user already exists.
    var dummy string
    err := db.QueryRow("SELECT username FROM accounts WHERE username = $1", req.Username).Scan(&dummy)
    if err == nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": "User already exists"})
        return
    } else if err != sql.ErrNoRows {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
        return
    }

    // Hash the password.
    hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not process password"})
        return
    }

    // Generate TOTP secret.
    key, err := totp.Generate(totp.GenerateOpts{
        Issuer:      "AuthService",
        AccountName: req.Username,
    })
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not generate TOTP"})
        return
    }

    // Generate QR code from the TOTP URL.
    png, err := qrcode.Encode(key.URL(), qrcode.Medium, 256)
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not generate QR code"})
        return
    }

    // Encode PNG to base64 for easy transport.
    qrBase64 := base64.StdEncoding.EncodeToString(png)

    // Insert account into database.
    _, err = db.Exec("INSERT INTO accounts (username, password, totp_secret) VALUES ($1, $2, $3)",
        req.Username, string(hash), key.Secret())
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not create account"})
        return
    }

    c.JSON(http.StatusOK, gin.H{
        "message": "Account created",
        "qr":      qrBase64,
        "secret": key.Secret(),
    })
}

// login authenticates a user using username, password and TOTP.
func login(c *gin.Context) {
    var req struct {
        Username string `json:"username"`
        Password string `json:"password"`
        TOTP     string `json:"totp"`
    }

    if err := c.ShouldBindJSON(&req); err != nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
        return
    }

    var account Account
    err := db.QueryRow("SELECT username, password, totp_secret FROM accounts WHERE username = $1",
        req.Username).Scan(&account.Username, &account.Password, &account.TOTPSecret)
    if err != nil {
        if err == sql.ErrNoRows {
            c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
        } else {
            c.JSON(http.StatusInternalServerError, gin.H{"error": "Database error"})
        }
        return
    }

    // Check password.
    if err := bcrypt.CompareHashAndPassword([]byte(account.Password), []byte(req.Password)); err != nil {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid credentials"})
        return
    }

    // Validate TOTP code.
    if !totp.Validate(req.TOTP, account.TOTPSecret) {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid TOTP"})
        return
    }

    // Generate JWT token.
    token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
        "username": account.Username,
        "exp":      time.Now().Add(72 * time.Hour).Unix(),
    })
    tokenString, err := token.SignedString([]byte(jwtSecret))
    if err != nil {
        c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create token"})
        return
    }

    c.JSON(http.StatusOK, gin.H{
        "token": tokenString,
    })
}

// verifyJWT provides an internal API to verify the JWT token.
func verifyJWT(c *gin.Context) {
    // Define a struct to match the expected JSON payload format
    var tokenRequest struct {
        JWT string `json:"JWT" binding:"required"`
    }

    // Parse the request body to extract the token
    if err := c.ShouldBindJSON(&tokenRequest); err != nil {
        c.JSON(http.StatusBadRequest, gin.H{"error": "Missing or invalid token format"})
        return
    }

    tokenString := tokenRequest.JWT
    
    // Validate the token itself
    token, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
        if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
            return nil, jwt.ErrSignatureInvalid
        }
        return []byte(jwtSecret), nil
    })
    
    if err != nil || !token.Valid {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
        return
    }

    claims, ok := token.Claims.(jwt.MapClaims)
    if !ok {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token claims"})
        return
    }

    username, ok := claims["username"].(string)
    if !ok {
        c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token claims"})
        return
    }

    c.JSON(http.StatusOK, gin.H{
        "username": username,
    })
}

func main() {
    if err := initDB(); err != nil {
        panic("Failed to connect to database: " + err.Error())
    }

    router := gin.Default()

    // Configure CORS
    config := cors.DefaultConfig()
    config.AllowAllOrigins = true
    config.AllowMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    config.AllowHeaders = []string{"Origin", "Content-Length", "Content-Type", "Authorization", "X-Requested-With", "Accept", "Accept-Encoding", "Cache-Control", "Connection", "Host", "Referer", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "User-Agent"}
    config.AllowCredentials = true
    config.ExposeHeaders = []string{"Content-Length"}
    config.MaxAge = 12 * time.Hour
    
    router.Use(cors.New(config))

    router.POST("/register", register)
    router.POST("/login", login)
    router.GET("/verify", verifyJWT)

    router.Run(":8080")
}