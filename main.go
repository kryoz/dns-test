package main

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Resolver struct {
	IP   string
	Name string
}

var (
	defaultResolvers = []Resolver{
		{"1.1.1.1", "Cloudflare"},
		{"1.0.0.1", "Cloudflare2"},
		{"8.8.8.8", "Google"},
		{"9.9.9.9", "Quad9"},
		{"94.140.14.14", "AdGuard"},
		{"185.222.222.222", "dns.sb"},
		{"223.6.6.6", "alibaba1"},
		{"223.5.5.5", "alibaba2"},
		{"45.11.45.11", "dns.sb2"},
		{"86.54.11.11", "DNS4EU-All-Filters"},
		{"86.54.11.100", "DNS4EU-All-Filters2"},
		{"176.9.93.198", "DNSforge-Normal"},
	}
	queryHost     *string
	queryAttempts *int
)

// Результат теста
type Result struct {
	Name     string
	IP       string
	UDPTime  int64
	DOTTime  int64
	UDPError error
	DOTError error
}

func loadResolversFromCSV(path string) ([]Resolver, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	r := csv.NewReader(file)
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}

	var result []Resolver
	for i, row := range rows {
		if i == 0 || len(row) < 2 {
			continue
		}
		result = append(result, Resolver{IP: row[0], Name: row[1]})
	}
	return result, nil
}

func testUDP(ip string, attempts int) (int64, error) {
	var total int64
	var success int
	var lastErr error

	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	msg := new(dns.Msg)
	msg.SetQuestion(*queryHost+".", dns.TypeA)

	for i := 0; i < attempts; i++ {
		start := time.Now()
		_, _, err := client.Exchange(msg, net.JoinHostPort(ip, "53"))
		elapsed := time.Since(start).Milliseconds()

		if err != nil {
			lastErr = err
			continue
		}
		total += elapsed
		success++
		time.Sleep(100 * time.Millisecond) // небольшая пауза между запросами
	}

	if success == 0 {
		return 0, fmt.Errorf("все %d попыток UDP провалились: %w", attempts, lastErr)
	}

	return total / int64(success), nil
}

func testDoT(ip string, attempts int) (int64, error) {
	var total int64
	var success int
	var lastErr error

	hostPort := net.JoinHostPort(ip, "853")
	dialer := &net.Dialer{Timeout: 2 * time.Second}

	for i := 0; i < attempts; i++ {
		_, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{
			ServerName:         ip,
			InsecureSkipVerify: true,
		})
		cancel() // освобождаем контекст сразу после подключения
		if err != nil {
			lastErr = err
			continue
		}

		// Отправляем DNS-запрос поверх TLS
		client := &dns.Client{Net: "tcp-tls"}
		msg := new(dns.Msg)
		msg.SetQuestion(*queryHost+".", dns.TypeA)

		start := time.Now()
		_, _, err = client.ExchangeWithConn(msg, &dns.Conn{Conn: conn})
		elapsed := time.Since(start).Milliseconds()
		conn.Close()

		if err != nil {
			lastErr = err
			continue
		}

		total += elapsed
		success++
		time.Sleep(100 * time.Millisecond)
	}

	if success == 0 {
		return 0, fmt.Errorf("все %d попыток DoT провалились: %w", attempts, lastErr)
	}

	return total / int64(success), nil
}

func worker(resolver Resolver, resultChan chan<- Result, wg *sync.WaitGroup, sem chan struct{}) {
	defer wg.Done()
	defer func() { <-sem }() // освобождаем слот

	sem <- struct{}{} // захватываем слот

	udpTime, udpErr := testUDP(resolver.IP, *queryAttempts)
	dotTime, dotErr := testDoT(resolver.IP, *queryAttempts)

	resultChan <- Result{
		Name:     resolver.Name,
		IP:       resolver.IP,
		UDPTime:  udpTime,
		DOTTime:  dotTime,
		UDPError: udpErr,
		DOTError: dotErr,
	}
}

func main() {
	csvPath := flag.String("csv", "resolvers.csv", "Путь к CSV с резолверами (опционально)")
	queryHost = flag.String("host", "cloud.yandex.ru", "Хост для тестирования")
	workers := flag.Int("w", 10, "Максимальное количество параллельных тестов")
	queryAttempts = flag.Int("t", 5, "Число тестовых запросов")
	flag.Parse()

	// Загружаем резолверы
	var resolvers []Resolver
	if _, err := os.Stat(*csvPath); err == nil {
		if r, err := loadResolversFromCSV(*csvPath); err != nil {
			log.Fatalf("Ошибка загрузки CSV: %v", err)
		} else {
			resolvers = r
			fmt.Printf("✅ Загружено %d резолверов из %s\n", len(resolvers), *csvPath)
		}
	} else {
		resolvers = defaultResolvers
		fmt.Printf("⚠️ CSV не найден, используем %d встроенных резолверов\n", len(resolvers))
	}

	// Каналы и синхронизация
	var wg sync.WaitGroup
	resultChan := make(chan Result, len(resolvers))
	sem := make(chan struct{}, *workers) // Ограничение параллелизма

	fmt.Printf("🚀 Запуск тестирования %d резолверов (макс. %d параллельно)...\n", len(resolvers), *workers)
	fmt.Printf("По %d запросов на хост %s \n", *queryAttempts, *queryHost)

	for _, r := range resolvers {
		wg.Add(1)
		go worker(r, resultChan, &wg, sem)
	}

	wg.Wait()
	close(resultChan)

	// Вывод результатов
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Printf("%-12s %-15s %-8s %-8s\n", "ИМЯ", "IP", "UDP", "DoT")
	fmt.Println(strings.Repeat("-", 60))

	for result := range resultChan {
		udpStr := fmt.Sprintf("%3d ms", result.UDPTime)
		dotStr := fmt.Sprintf("%3d ms", result.DOTTime)
		if result.UDPError != nil {
			udpStr = "FAIL"
		}
		if result.DOTError != nil {
			dotStr = "FAIL"
		}
		fmt.Printf("%-12s %-15s %-8s %-8s\n",
			truncate(result.Name, 11), result.IP, udpStr, dotStr)
	}
}

// truncate обрезает строку до заданной длины
func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}
