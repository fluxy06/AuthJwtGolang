package main

import (
	"auth/internal/handlers"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"

	_ "github.com/lib/pq"
)

func main() {
	// Подключение к базе данных
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL must be set")
	}
	jwtSecret := os.Getenv("JWT_SECRET")
	if len(jwtSecret) < 32 {
		log.Fatal("JWT_SECRET must be set to at least 32 characters")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatal("Ошибка подключения к базе данных:", err)
	}
	defer db.Close()

	// Проверяем соединение
	if err := db.Ping(); err != nil {
		log.Fatal("База данных недоступна:", err)
	}

	// Создаем обработчики
	handler := handlers.NewHandler(db, []byte(jwtSecret))

	// Публичные маршруты
	http.HandleFunc("/register", handler.Register)
	http.HandleFunc("/login", handler.Login)
	http.HandleFunc("/logout", handler.Logout)

	// Пример защищенного маршрута
	http.Handle("/profile", handler.AuthMiddleware(http.HandlerFunc(profileHandler)))

	log.Println("Сервер запущен на :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

// profileHandler — защищённый эндпоинт
func profileHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := handlers.GetUserIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	w.Write([]byte("Ваш user ID: " + fmt.Sprint(userID)))
}
