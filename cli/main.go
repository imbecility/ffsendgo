package main

import (
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"

	"github.com/imbecility/colorgo/clih"
	"github.com/imbecility/colorgo/colors"
	"github.com/imbecility/ffsendgo"
)

var (
	version          = "dev"
	buildTime        = ""
	commitHash       = ""
	usage            = "%s [-host <url>] [-all] <путь | [-overwrite] [-output] URL>\n\n"
	cmdUsageTemplate = `программа автоматически определяет действие:
  - если передан путь к файлу или папке, начнется их выгрузка. 
  - если передан URL на файл FFSend, начнется скачивание в текущую рабочую директорию.`
)

func printVersionInfo() {
	var info strings.Builder
	info.WriteString(version)
	if buildTime != "" {
		info.WriteString(fmt.Sprintf(" (%s)", buildTime))
	}
	if commitHash != "" {
		info.WriteString(fmt.Sprintf("\ncomit-hash: %s", commitHash))
	}
	fmt.Printf(info.String())
	os.Exit(0)
}

func main() {
	host := flag.String("host", "", "свой конкретный URL инстанса FFSend для выгрузки")
	uploadToAll := flag.Bool("all", false, "выгрузка на все подходящие инстансы которые найдет программа")
	overwriteExists := flag.Bool("overwrite", false, "перезаписать файл если он уже существует")
	outputFolder := flag.String("output", "", "папка для сохранения файла")
	appVersion := flag.Bool("version", false, "версия программы")

	flag.Usage = func() {
		cliName := os.Args[0]
		usageStr := fmt.Sprintf(usage, cliName)
		cliHelp := clih.GetFlagDescriptions(clih.FlagDescriptionsConfig{
			CliName:     &cliName,
			Usage:       &usageStr,
			Description: &cmdUsageTemplate,
		})
		fmt.Fprintln(os.Stderr, cliHelp)

	}

	flag.Parse()

	if *appVersion {
		printVersionInfo()
	}

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}

	target := flag.Arg(0)

	if ffsendgo.ShareURLPattern.MatchString(target) {
		if err := ffsendgo.DownloadFile(target, overwriteExists, outputFolder); err != nil {
			log.Fatal(colors.CRed(err.Error(), colors.Bold))
		}
		return
	}
	_, _, pathErr := ffsendgo.IsPathExists(target)
	if pathErr == nil {
		if err := ffsendgo.Uploader(target, host, uploadToAll); err != nil {
			log.Fatal(colors.CRed(err.Error(), colors.Bold))
		}
		return
	}
	u, err := url.Parse(target)
	isLikeURL := err == nil && u.Scheme != "" && u.Host != ""

	if isLikeURL {
		neededUrl := colors.CYellow("https://[inastance.host]/download/[0-9a-fA-F]/#[***]")
		log.Fatal(colors.CRed(fmt.Sprintf("❌ aргумент '%s' не я вляется валидной ссылкой вида\n%s для скачивания ffsend!", target, neededUrl), colors.Bold))
	} else {
		log.Fatal(colors.CRed(pathErr.Error(), colors.Bold))
	}
}
