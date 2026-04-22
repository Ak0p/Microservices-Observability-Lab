package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type Config struct {
	Port         string
	IOServiceURL string
	AuthService  string
	JWTSecretKey string
	CacheSize    int
	CacheTTL     time.Duration
}

type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type Message struct {
	ID        int64     `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Content   string    `json:"content"`
	Timestamp time.Time `json:"timestamp"`
}

type Server struct {
	router    *gin.Engine
	config    Config
	clients   map[chan Message]bool
	cache     []Message
	mutex     sync.Mutex
	lastFlush time.Time
}

func main() {
	s := NewServer()
	s.SetupRoutes()
	log.Printf("Backend service starting on port %s", s.config.Port)


    // Configure CORS
    config := cors.DefaultConfig()
    config.AllowAllOrigins = true
    config.AllowMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
    config.AllowHeaders = []string{"Origin", "Content-Length", "Content-Type", "Authorization"}
    config.AllowCredentials = true
    
    s.router.Use(cors.New(config))



	s.router.Run(":" + s.config.Port)
}

func NewServer() *Server {
	cfg := Config{
		Port:         getEnv("PORT", "3000"),
		IOServiceURL: getEnv("IO_SERVICE_URL", "http://localhost:4000"),
		AuthService:  getEnv("AUTH_SERVICE", "http://localhost:8080"),
		JWTSecretKey: getEnv("JWT_SECRET_KEY", "your-secret-key"),
		CacheSize:    100,
		CacheTTL:     3600 * time.Second,
	}

	return &Server{
		router:    gin.Default(),
		config:    cfg,
		clients:   make(map[chan Message]bool),
		cache:     []Message{},
		lastFlush: time.Now(),
	}
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}

func (s *Server) SetupRoutes() {
	auth := s.router.Group("/")
	auth.Use(s.jwtAuthMiddleware())
	{
		auth.GET("/events", s.eventsHandler)
		auth.POST("/message", s.messageHandler)
	}
}

func (s *Server) jwtAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenStr := extractToken(c)
		username, err := s.validateTokenWithAuthService(tokenStr)
		if err != nil || username == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		user, err := extractUserFromJWT(tokenStr)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		c.Set("user", user)
		c.Next()
	}
}

func extractToken(c *gin.Context) string {
	tok := c.GetHeader("Authorization")
	parts := strings.Split(tok, " ")
	if len(parts) == 2 {
		return parts[1]
	}
	return ""
}

func (s *Server) validateTokenWithAuthService(token string) (string, error) {
	payload, _ := json.Marshal(map[string]string{"JWT": token})
	req, _ := http.NewRequest("GET", s.config.AuthService+"/verify", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", err
	}
	var res struct{ Valid string `json:"username"` }
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", err
	}
	return res.Valid, nil
}

func extractUserFromJWT(tokenStr string) (*User, error) {
	tok, _, err := new(jwt.Parser).ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	claims := tok.Claims.(jwt.MapClaims)
	return &User{
		ID:       fmt.Sprintf("%v", claims["sub"]),
		Username: fmt.Sprintf("%v", claims["username"]),
		Email:    fmt.Sprintf("%v", claims["email"]),
	}, nil
}

func (s *Server) eventsHandler(c *gin.Context) {
	// First load recent messages
	resp, err := http.Get(s.config.IOServiceURL + "/recent")
	if err == nil && resp.StatusCode == http.StatusOK {
		var messages []Message
		if err := json.NewDecoder(resp.Body).Decode(&messages); err == nil {
			for _, msg := range messages {
				data, _ := json.Marshal(msg)
				fmt.Fprintf(c.Writer, "data: %s\n\n", data)
				c.Writer.Flush()
			}
		}
		resp.Body.Close()
	}

	// Then set up SSE connection
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")

	msgChan := make(chan Message, 10)
	s.mutex.Lock()
	s.clients[msgChan] = true
	s.mutex.Unlock()
	
	defer func() {
		s.mutex.Lock()
		delete(s.clients, msgChan)
		s.mutex.Unlock()
		close(msgChan)
	}()

	for {
		select {
		case msg := <-msgChan:
			data, _ := json.Marshal(msg)
			fmt.Fprintf(c.Writer, "data: %s\n\n", data)
			c.Writer.Flush()
		case <-c.Request.Context().Done():
			return
		}
	}
}

func (s *Server) messageHandler(c *gin.Context) {
	user := c.MustGet("user").(*User)
	var req struct{ Content string `json:"content"` }
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input"})
		return
	}

	msg := Message{
		UserID:    user.ID,
		Username:  user.Username,
		Content:   req.Content,
		Timestamp: time.Now().UTC(),
	}

	s.mutex.Lock()
	s.cache = append(s.cache, msg)
	s.mutex.Unlock()

	s.broadcastMessage(msg)
	s.flushIfNeeded()
	c.JSON(http.StatusCreated, gin.H{"success": true})
}

func (s *Server) broadcastMessage(msg Message) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	for ch := range s.clients {
		select {
		case ch <- msg:
		default:
		}
	}
}

func (s *Server) flushIfNeeded() {
	fmt.Printf("Cache size: %d, last flush: %s\n", len(s.cache), s.lastFlush)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if len(s.cache) >= s.config.CacheSize || time.Since(s.lastFlush) >= s.config.CacheTTL {
		data, _ := json.Marshal(s.cache)
		resp, err := http.Post(s.config.IOServiceURL+"/batch", "application/json", bytes.NewReader(data))
		if err != nil {
			log.Printf("Failed to send batch: %v", err)
			return
		}
		if resp.StatusCode != http.StatusCreated {
			log.Printf("Failed to send batch, status code: %d,", resp.StatusCode)
			return
		}
		resp.Body.Close()
		log.Printf("Flushed %d messages to IO service", len(s.cache))
		// Clear the cache after successful flush
		// to avoid sending the same messages again
		s.cache = []Message{}
		s.lastFlush = time.Now()
		fmt.Printf("Flushed %d messages to IO service\n", len(s.cache))
	}
}