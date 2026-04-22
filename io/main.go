// chat-io/main.go
package main

import (
	"database/sql"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/lib/pq"
)

type Message struct {
	ID        int64     `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Content   string    `json:"content"`
	Timestamp time.Time `json:"timestamp"`
}

var db *sql.DB



func storeMessagesHandler(c *gin.Context) {
	var messages []Message
	if err := c.BindJSON(&messages); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid batch"})
		return
	}

	tx, err := db.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start transaction"})
		log.Printf("failed to start transaction: %v", err)
		return
	}

	stmt, err := tx.Prepare(`
		INSERT INTO messages (user_id, username, content, timestamp)
		VALUES ($1, $2, $3, $4)
	`)
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to prepare statement"})
		log.Printf("failed to prepare statement: %v", err)
		return
	}

	for _, msg := range messages {
		_, err := stmt.Exec(msg.UserID, msg.Username, msg.Content, msg.Timestamp)
		if err != nil {
			tx.Rollback()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to insert message"})
			log.Printf("failed to insert message: %v", err)
			return
		}
	}

	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to commit transaction"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"status": "messages stored"})
}

func recentMessagesHandler(c *gin.Context) {
	since := time.Now().Add(-48 * time.Hour)
	rows, err := db.Query(`
		SELECT id, user_id, username, content, timestamp
		FROM messages
		WHERE timestamp >= $1
		ORDER BY timestamp ASC
	`, since)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "query failed"})
		return
	}
	defer rows.Close()

	var messages []Message
	for rows.Next() {
		var msg Message
		if err := rows.Scan(&msg.ID, &msg.UserID, &msg.Username, &msg.Content, &msg.Timestamp); err != nil {
			continue
		}
		messages = append(messages, msg)
	}

	c.JSON(http.StatusOK, messages)
}

func main() {
	// Connect to PostgreSQL
	connStr := "host=postgres-io port=5432 user=postgres password=postgres dbname=messages sslmode=disable"
	var err error
	db, err = sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal(err)
	}

	router := gin.Default()

	router.POST("/batch", storeMessagesHandler)
	router.GET("/recent", recentMessagesHandler)

	log.Println("IO service running on :4000")
	router.Run(":4000")
}
