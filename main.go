package main

import (
	"bufio"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"
)

const version = "v2.0.0"

func printIntro() {
	fmt.Println("=========================================================")
	fmt.Println("\x1b[47m                                                         \x1b[0m")
	fmt.Printf("\x1b[44m\x1b[1;37m            [3gsearcher] %s            \x1b[0m\n", version)
	fmt.Println("\x1b[41m                                                         \x1b[0m")
	fmt.Println("=========================================================")
}

type TrieNode struct {
	children [2]*TrieNode
	isPrefix bool
}

type CIDRTrie struct {
	root *TrieNode
}

func NewCIDRTrie() *CIDRTrie {
	return &CIDRTrie{root: &TrieNode{}}
}

func (t *CIDRTrie) Insert(prefix netip.Prefix) {
	addr := prefix.Addr()
	bits := addr.AsSlice()
	limit := prefix.Bits()

	current := t.root
	for i := 0; i < limit; i++ {
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (bits[byteIdx] >> bitIdx) & 1

		if current.children[bit] == nil {
			current.children[bit] = &TrieNode{}
		}
		current = current.children[bit]
	}
	current.isPrefix = true
}

// HasAnyMatch возвращает true при первом же обнаруженном пересечении
func (t *CIDRTrie) HasAnyMatch(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	bits := addr.AsSlice()
	limit := prefix.Bits()

	current := t.root
	for i := 0; i < limit; i++ {
		if current.isPrefix {
			return true // Пересечение с более широкой сетью из базы
		}
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (bits[byteIdx] >> bitIdx) & 1

		if current.children[bit] == nil {
			return false
		}
		current = current.children[bit]
	}
	// Если дошли до конца префикса цели, значит либо точное совпадение, 
	// либо внутри этой цели есть более мелкие подсети из базы.
	return true 
}

func main() {
	printIntro()

	// 1. Загружаем базу
	baseFile, err := os.Open("base.txt")
	if err != nil {
		log.Fatalf("[-] Ошибка открытия base.txt: %v", err)
	}
	defer baseFile.Close()

	trie := NewCIDRTrie()
	baseScanner := bufio.NewScanner(baseFile)

	fmt.Println("[+] Загрузка базы подсетей...")
	baseCount := 0
	for baseScanner.Scan() {
		line := strings.TrimSpace(baseScanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		prefix, err := netip.ParsePrefix(parts[0])
		if err != nil {
			addr, errAddr := netip.ParseAddr(parts[0])
			if errAddr == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
		}
		trie.Insert(prefix)
		baseCount++
	}
	fmt.Printf("[+] Загружено %d записей из базы.\n", baseCount)

	// 2. Читаем цели и фильтруем
	targetFile, err := os.Open("target.txt")
	if err != nil {
		log.Fatalf("[-] Ошибка открытия target.txt: %v", err)
	}
	defer targetFile.Close()

	// Создаем файл для чистых результатов
	outFile, err := os.Create("clean_target.txt")
	if err != nil {
		log.Fatalf("[-] Ошибка создания clean_target.txt: %v", err)
	}
	defer outFile.Close()
	writer := bufio.NewWriter(outFile)

	fmt.Println("[+] Фильтрация целей...")
	startTime := time.Now()

	targetScanner := bufio.NewScanner(targetFile)
	totalTargets := 0
	dirtyCount := 0
	cleanCount := 0

	for targetScanner.Scan() {
		line := strings.TrimSpace(targetScanner.Text())
		if line == "" {
			continue
		}
		// Сохраняем комментарии как есть
		if strings.HasPrefix(line, "#") {
			writer.WriteString(line + "\n")
			continue
		}

		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}

		totalTargets++
		cidrStr := parts[0]
		prefix, err := netip.ParsePrefix(cidrStr)
		if err != nil {
			addr, errAddr := netip.ParseAddr(cidrStr)
			if errAddr == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				// Если строка не парсится, сохраняем её (на всякий случай)
				writer.WriteString(line + "\n")
				continue
			}
		}

		if trie.HasAnyMatch(prefix) {
			dirtyCount++
			// Логируем только факт удаления без спама деталями
			log.Printf("[DROP] Цель %s исключена (пересекается с базой)", cidrStr)
		} else {
			cleanCount++
			// Записываем оригинальную строку (с её описанием, если оно было)
			writer.WriteString(line + "\n")
		}
	}
	writer.Flush()

	fmt.Println("---------------------------------------------------------")
	fmt.Printf("[+] Фильтрация завершена за %v\n", time.Since(startTime))
	fmt.Printf("[+] Всего целей обработано: %d\n", totalTargets)
	fmt.Printf("[-] Исключено (грязные):   %d\n", dirtyCount)
	fmt.Printf("[+] Сохранено (чистые):    %d -> записаны в clean_target.txt\n", cleanCount)
}
