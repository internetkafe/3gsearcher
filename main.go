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

const version = "v1.9.2"

func printIntro() {
	fmt.Println("=========================================================")
	fmt.Println("\x1b[47m                                                         \x1b[0m")
	fmt.Printf("\x1b[44m\x1b[1;37m                [3gsearcher] %s                \x1b[0m\n", version)
	fmt.Println("\x1b[41m                                                         \x1b[0m")
	fmt.Println("=========================================================")
}

type TrieNode struct {
	children [2]*TrieNode
	isPrefix bool
	network  string
	owner    string
}

type CIDRTrie struct {
	root *TrieNode
}

func NewCIDRTrie() *CIDRTrie {
	return &CIDRTrie{root: &TrieNode{}}
}

func (t *CIDRTrie) Insert(prefix netip.Prefix, owner string) {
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
	current.network = prefix.String()
	current.owner = owner
}

func collectAllMatches(node *TrieNode, results *[]*TrieNode) {
	if node == nil {
		return
	}
	if node.isPrefix {
		*results = append(*results, node)
	}
	collectAllMatches(node.children[0], results)
	collectAllMatches(node.children[1], results)
}

func (t *CIDRTrie) MatchAll(prefix netip.Prefix) []*TrieNode {
	addr := prefix.Addr()
	bits := addr.AsSlice()
	limit := prefix.Bits()

	current := t.root
	var matches []*TrieNode

	for i := 0; i < limit; i++ {
		if current.isPrefix {
			matches = append(matches, current)
		}
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (bits[byteIdx] >> bitIdx) & 1

		if current.children[bit] == nil {
			current = nil
			break
		}
		current = current.children[bit]
	}
	
	if current != nil {
		if current.isPrefix {
			matches = append(matches, current)
		}
		collectAllMatches(current.children[0], &matches)
		collectAllMatches(current.children[1], &matches)
	}

	return matches
}

func main() {
	printIntro()

	baseFile, err := os.Open("base.txt")
	if err != nil {
		log.Fatalf("[-] Ошибка: %v", err)
	}
	defer baseFile.Close()

	trie := NewCIDRTrie()
	scanner := bufio.NewScanner(baseFile)

	fmt.Println("[+] Загрузка базы подсетей in-memory...")
	startTime := time.Now()
	count := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}

		cidrStr := parts[0]
		owner := "Unknown"
		if len(parts) > 1 {
			owner = strings.Join(parts[1:], " ")
		}

		prefix, err := netip.ParsePrefix(cidrStr)
		if err != nil {
			addr, errAddr := netip.ParseAddr(cidrStr)
			if errAddr == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
		}

		trie.Insert(prefix, owner)
		count++
	}

	fmt.Printf("[+] Успешно загружено %d подсетей за %v\n", count, time.Since(startTime))
	fmt.Println("[+] Чтение и парсинг целей из target.txt...")
	fmt.Println("---------------------------------------------------------")

	scanStartTime := time.Now()

	targetFile, err := os.Open("target.txt")
	if err != nil {
		log.Fatalf("[-] Ошибка: %v", err)
	}
	defer targetFile.Close()

	targetScanner := bufio.NewScanner(targetFile)
	foundCount := 0

	for targetScanner.Scan() {
		line := strings.TrimSpace(targetScanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}

		cidrStr := parts[0]

		prefix, err := netip.ParsePrefix(cidrStr)
		if err != nil {
			addr, errAddr := netip.ParseAddr(cidrStr)
			if errAddr == nil {
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
		}

		matches := trie.MatchAll(prefix)
		for _, m := range matches {
			log.Printf("[FOUND] Цель %s пересекается с базой %s [%s]", cidrStr, m.network, m.owner)
			foundCount++
		}
	}

	scanDuration := time.Since(scanStartTime)

	fmt.Println("---------------------------------------------------------")
	fmt.Printf("[+] Сканирование окончено. Всего найдено совпадений: %d\n", foundCount)
	fmt.Printf("[+] Время выполнения сверки по дереву: %v\n", scanDuration)
}
