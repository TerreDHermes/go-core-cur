package scan

import (
	"fmt"
	"strings"

	"cve-patch-viewer/internal/applicability/task"
)

func verdictNotGo(fileCount int, targeted bool) string {
	text := "Не было найдено ни одного go.mod. Проект реализован не на Go, анализ по модулям и vendor не проводился. Патч запрошен."
	switch {
	case fileCount == 0:
		return text + " Файлов в патче нет, поэтому фразы для поиска взяты из описания."
	case targeted:
		return text + fmt.Sprintf(" В патче файлов: %d. По ним собран точечный поиск по дереву.", fileCount)
	default:
		return text + fmt.Sprintf(" В патче файлов: %d, но фразы из diff не выделились, поиск идёт по описанию.", fileCount)
	}
}

func verdictNoVendor(in Input, goModPath string, patchMissing bool) string {
	verdict := fmt.Sprintf("Пакет %s действительно есть в %s. Но рядом директории vendor нет. В связи с этим, анализ для текущего go.mod завершен - без vendor анализ невозможен.", in.PackageName, goModPath)
	if patchMissing {
		verdict += " Патч тоже не найден."
	}
	return verdict
}

func verdictNoPatch(in Input, goModPath string) string {
	return fmt.Sprintf("Пакет %s действительно есть в %s. И рядом с ним лежит директория vendor. Но патч не найден.", in.PackageName, goModPath)
}

func verdictPatchFiles(in Input, goModPath string, matches []task.PatchFileMatch) string {
	verdict := fmt.Sprintf("Пакет %s действительно есть в %s. И рядом с ним лежит директория vendor.", in.PackageName, goModPath)
	found := uniquePaths(foundPaths(matches))
	if len(found) == 0 {
		return verdict + " Ни один файл патча в vendor не найден."
	}
	if allRelocated(matches) {
		return verdict + " Файлы патча по своим путям не найдены. Тот же код найден в: " + strings.Join(found, ", ") + "."
	}
	return verdict + " В vendor найдены файлы патча: " + strings.Join(found, ", ") + "."
}

func verdictRootPatchFiles(found []string) string {
	verdict := "Пакет указан как root, поэтому go.mod не искался. Файлы патча искались от корня репозитория."
	if len(found) == 0 {
		return verdict + " Ни один файл патча в корне не найден."
	}
	return verdict + " В корне найдены файлы патча: " + strings.Join(found, ", ") + "."
}

func verdictMovedRoot(found []string) string {
	return "Пакет указан как root, поэтому go.mod не искался. Файлы патча по своим путям не найдены. Тот же код найден в: " + strings.Join(uniquePaths(found), ", ") + "."
}

func verdictMovedTree(in Input, goModPath string, found []string) string {
	return fmt.Sprintf("Пакет %s действительно есть в %s. Файлы патча по своим путям не найдены. Тот же код найден в: %s.", in.PackageName, goModPath, strings.Join(uniquePaths(found), ", "))
}

func allRelocated(matches []task.PatchFileMatch) bool {
	found := false
	for _, match := range matches {
		if !match.Found {
			continue
		}
		found = true
		if !match.Relocated {
			return false
		}
	}
	return found
}

func uniquePaths(paths []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, path)
	}
	return out
}

func verdictRootNoPatch() string {
	return "Пакет указан как root, поэтому go.mod не искался. Анализ идёт от корня репозитория. Но патч не найден."
}

func grepFacts(g task.GrepReport) string {
	list := strings.Join(g.Patterns, ", ")
	if list == "" {
		list = "(фразы не выделены)"
	}
	origin := "из описания"
	if g.Source == "patch" {
		origin = "из патча"
	}
	text := fmt.Sprintf("Для поиска по проекту выбраны фразы %s: %s. Совпадений сохранено: %d. Кусков файлов сохранено: %d.", origin, list, len(g.Hits), len(g.Excerpts))
	if g.Truncated {
		text += " Список совпадений обрезан до фиксированного размера."
	}
	return text
}

func verdictExtraRoot(found []string) string {
	return "Имя пакета задано не как root, но файлы патча дополнительно проверены от корня репозитория. В корне найдены файлы патча: " + strings.Join(found, ", ") + "."
}

func decideApplicability(report task.Report, verdict string) string {
	if report.PatchApplied != nil && report.PatchApplied.Applied {
		return task.NotApplicable
	}
	if report.Reach != nil && report.Reach.Reachable != nil {
		if *report.Reach.Reachable {
			return task.Applicable
		}
		return task.NotApplicable
	}
	if report.Feature != nil && report.Feature.Used != nil {
		if *report.Feature.Used {
			return task.Applicable
		}
		return task.NotApplicable
	}
	if report.Feature != nil {
		return task.Uncertain
	}
	if patchFileFound(report) {
		return task.Uncertain
	}
	if report.Grep != nil && len(report.Grep.Hits) == 0 {
		return task.NotApplicable
	}
	if report.Grep != nil {
		return task.ClassifyVerdict(verdict)
	}
	switch report.Stage {
	case task.StagePackageAbsent:
		return task.NotApplicable
	case task.StageNoVendor, task.StageNoPatch, task.StageNotGo, task.StageStdlibUnpinned, task.StageStdlibNoSource:
		return task.Uncertain
	}
	if len(report.PatchFiles) > 0 {
		return task.NotApplicable
	}
	return task.Uncertain
}

func formatAliases(ids []string, cveID string) string {
	var aliases string
	for _, id := range ids {
		if id == cveID {
			continue
		}
		if len(aliases) == 0 {
			aliases = id
			continue
		}
		aliases = aliases + ", " + id
	}
	if len(aliases) == 0 {
		return ""
	}
	return "(" + aliases + ")"
}
