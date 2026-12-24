package crop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The inventory of the calls into the packages that it lists is the table
// between these markers in REVIEW_CRYPTO.md.
const (
	cryptoInventoryFile  = "REVIEW_CRYPTO.md"
	cryptoInventoryBegin = "<!-- inventory:begin -->"
	cryptoInventoryEnd   = "<!-- inventory:end -->"
)

// cryptoCall is a reference that a function of crop makes to a function,
// method or variable of a package that the inventory lists (see
// isCryptoPackage), named as cryptoCallee names it, or a composite literal of
// one of its types, such as the options of a signature, named as cryptoType
// names it.
type cryptoCall struct {
	function, callee string
}

// TestCryptoInventory checks that the inventory in REVIEW_CRYPTO.md lists
// every call that crop's library code makes into a package it lists, and every
// literal of such a package's type, such as a signature's options, by the function
// that makes it, and no call that it does not make: a new call fails
// until a reviewer has written down its contract and why crop's use is
// correct, and an entry whose call is gone fails too. It type-checks the
// package, so that it also finds method calls on values, such as an AEAD's
// Seal, which a search of the source for package names misses.
func TestCryptoInventory(t *testing.T) {
	t.Parallel()

	found, linked, err := externalCryptoCalls()
	if err != nil {
		t.Fatal(err)
	}
	listed, err := readCryptoInventory()
	if err != nil {
		t.Fatal(err)
	}

	var missing, stale []string
	for call, positions := range found {
		if !listed[call] {
			missing = append(missing, fmt.Sprintf("%s → %s (%s)", call.function, call.callee, positions[0]))
		}
	}
	for call := range listed {
		// Only a build with GOEXPERIMENT=runtimesecret links runtime/secret
		// and makes its call; any other leaves its row to that build. Every
		// other row is checked in every build, so that a row whose package
		// no build links, such as a misspelt one, is reported.
		pkg, _, _ := strings.Cut(call.callee, ".")
		if _, ok := found[call]; !ok && (pkg != "secret" || linked[pkg]) {
			stale = append(stale, fmt.Sprintf("%s → %s", call.function, call.callee))
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		t.Errorf("%s has no entry for these calls; check each callee's contract, comment the call and add it, "+
			"or add a general-purpose package with no cryptographic contract to notCryptoPackages:\n%s",
			cryptoInventoryFile, strings.Join(missing, "\n"))
	}
	if len(stale) > 0 {
		slices.Sort(stale)
		t.Errorf("%s lists calls that crop does not make; remove them:\n%s", cryptoInventoryFile, strings.Join(stale, "\n"))
	}
}

// notCryptoPackages are the standard library packages whose calls the
// inventory leaves out: general-purpose ones, whose functions have no
// cryptographic contract of their own. Crop also uses them on keys and their
// encodings, such as strings.Split on the text format; such uses are reviewed
// with the code that makes them.
var notCryptoPackages = []string{
	"bytes", "cmp", "errors", "fmt", "io", "maps", "math", "slices",
	"strconv", "strings", "sync", "sync/atomic", "time", "unicode/utf8",
}

// isCryptoPackage reports whether the inventory lists the calls into the
// package with the import path: every package but crop and those in
// notCryptoPackages. A package that nobody has classified yet is listed, so
// that a call into it fails the test until someone reviews it.
func isCryptoPackage(path string) bool {
	return path != "github.com/mycoria/crop" && !slices.Contains(notCryptoPackages, path)
}

// goListPackage is what go list reports of a package.
type goListPackage struct {
	ImportPath string
	Name       string
	Export     string
	GoFiles    []string
	DepOnly    bool
}

// externalCryptoCalls type-checks crop's library code and returns its calls
// into the packages that the inventory lists, each with where it is made, and
// the names of the packages that the build links.
func externalCryptoCalls() (calls map[cryptoCall][]token.Position, linked map[string]bool, err error) {
	// go list builds the export data of every dependency, from which the
	// type checker imports them, and names crop's files for this platform.
	cmd := exec.Command("go", "list", "-deps", "-export", "-json=ImportPath,Name,Export,GoFiles,DepOnly", ".")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("go list: %w: %s", err, stderr.Bytes())
	}
	var self goListPackage
	exports := make(map[string]string)
	linked = make(map[string]bool)
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			return nil, nil, fmt.Errorf("go list: %w", err)
		}
		exports[pkg.ImportPath] = pkg.Export
		linked[pkg.Name] = true
		if !pkg.DepOnly {
			self = pkg
		}
	}

	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(self.GoFiles))
	for _, name := range self.GoFiles {
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, file)
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		export := exports[path]
		if export == "" {
			return nil, fmt.Errorf("no export data for %q", path)
		}
		return os.Open(export)
	})}
	if _, err := conf.Check(self.ImportPath, fset, files, info); err != nil {
		return nil, nil, err
	}

	calls = make(map[cryptoCall][]token.Position)
	packageNames := make(map[string]string)
	var errs []error
	for _, file := range files {
		for _, decl := range namedDecls(file) {
			record := func(pkg *types.Package, callee string, pos token.Pos) {
				// Callees are named by package name, which must therefore
				// stand for one package only.
				if path, ok := packageNames[packageName(pkg)]; ok && path != pkg.Path() {
					errs = append(errs, fmt.Errorf("packages %q and %q have the same name", path, pkg.Path()))
				}
				packageNames[packageName(pkg)] = pkg.Path()
				call := cryptoCall{function: decl.name, callee: callee}
				calls[call] = append(calls[call], fset.Position(pos))
			}
			ast.Inspect(decl.node, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CompositeLit:
					if pkg, callee := cryptoType(info.TypeOf(n)); pkg != nil {
						record(pkg, callee, n.Lbrace)
					}
				case *ast.SelectorExpr:
					if pkg, callee := cryptoCallee(info, n); pkg != nil {
						record(pkg, callee, n.Sel.Pos())
						// The callee of a method called on a package's
						// variable, such as binary.BigEndian.PutUint64, names
						// the variable already.
						return packageVar(info, n.X) == nil
					}
				}
				return true
			})
		}
	}
	return calls, linked, errors.Join(errs...)
}

// packageName returns the name that the inventory gives a package: its own,
// or jsonv2 for encoding/json/v2, which crop imports under that name, as its
// own is json, like that of encoding/json.
func packageName(pkg *types.Package) string {
	if pkg.Path() == "encoding/json/v2" {
		return "jsonv2"
	}
	return pkg.Name()
}

// packageVar returns the package-level variable that expr names as a
// qualified identifier, such as binary.BigEndian, or nil.
func packageVar(info *types.Info, expr ast.Expr) *types.Var {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if _, ok := info.Selections[sel]; ok {
		return nil
	}
	v, ok := info.Uses[sel.Sel].(*types.Var)
	if !ok || v.Pkg() == nil || v.Parent() != v.Pkg().Scope() {
		return nil
	}
	return v
}

// namedDecl is a top-level declaration with the name that the inventory
// gives it: "F" for a function, "T.M" or "(*T).M" for a method, and "var x"
// for a variable.
type namedDecl struct {
	name string
	node ast.Node
}

// namedDecls returns the top-level declarations of the file.
func namedDecls(file *ast.File) []namedDecl {
	var decls []namedDecl
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			decls = append(decls, namedDecl{funcName(decl), decl})
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				names := make([]string, 0, len(value.Names))
				for _, ident := range value.Names {
					names = append(names, ident.Name)
				}
				decls = append(decls, namedDecl{decl.Tok.String() + " " + strings.Join(names, ", "), value})
			}
		}
	}
	return decls
}

// funcName returns the name of a function, or of a method with its receiver
// type.
func funcName(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	recv := decl.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		return "(*" + types.ExprString(star.X) + ")." + decl.Name.Name
	}
	return types.ExprString(recv) + "." + decl.Name.Name
}

// cryptoCallee returns the listed package (see isCryptoPackage) of the function,
// method or variable that sel refers to, and its name: the package's name,
// then for a method the type's, such as "cipher.AEAD.Seal". It returns nil for
// any other selector, such as a field, a constant or a type.
func cryptoCallee(info *types.Info, sel *ast.SelectorExpr) (*types.Package, string) {
	selection, ok := info.Selections[sel]
	if !ok {
		// A qualified identifier, such as rand.Read or rand.Reader.
		switch obj := info.Uses[sel.Sel].(type) {
		case *types.Func, *types.Var:
			if pkg := obj.Pkg(); pkg != nil && isCryptoPackage(pkg.Path()) {
				return pkg, packageName(pkg) + "." + obj.Name()
			}
		}
		return nil, ""
	}
	fn, ok := selection.Obj().(*types.Func)
	if !ok {
		return nil, ""
	}
	// Name a method called on a package's variable by the variable, such as
	// binary.BigEndian.PutUint64, as its type may be unexported.
	if v := packageVar(info, sel.X); v != nil && isCryptoPackage(v.Pkg().Path()) {
		return v.Pkg(), packageName(v.Pkg()) + "." + v.Name() + "." + fn.Name()
	}
	// Name a method by the type it is called on, so that the Write of a
	// hash.Hash is hash's, not io's, whose io.Writer declares it; and by the
	// type that declares it, if that type is embedded in one of crop's.
	for _, recv := range []types.Type{selection.Recv(), fn.Signature().Recv().Type()} {
		recv = types.Unalias(recv)
		if ptr, ok := recv.(*types.Pointer); ok {
			recv = types.Unalias(ptr.Elem())
		}
		named, ok := recv.(*types.Named)
		if !ok {
			continue
		}
		if pkg := named.Obj().Pkg(); pkg != nil && isCryptoPackage(pkg.Path()) {
			return pkg, packageName(pkg) + "." + named.Obj().Name() + "." + fn.Name()
		}
	}
	return nil, ""
}

// cryptoType returns the listed package (see isCryptoPackage) of a named type
// and its name, such as "cbor.DecOptions", or nil for any other type.
func cryptoType(t types.Type) (*types.Package, string) {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return nil, ""
	}
	pkg := named.Obj().Pkg()
	if pkg == nil || !isCryptoPackage(pkg.Path()) {
		return nil, ""
	}
	return pkg, packageName(pkg) + "." + named.Obj().Name()
}

// inventoryCode matches the code spans of a table row of the inventory.
var inventoryCode = regexp.MustCompile("`([^`]+)`")

// readCryptoInventory returns the calls that the inventory lists: each row
// names a function in its first cell and the callees it calls in its second.
func readCryptoInventory() (map[cryptoCall]bool, error) {
	doc, err := os.ReadFile(cryptoInventoryFile)
	if err != nil {
		return nil, err
	}
	_, rest, okBegin := strings.Cut(string(doc), cryptoInventoryBegin)
	table, _, okEnd := strings.Cut(rest, cryptoInventoryEnd)
	if !okBegin || !okEnd {
		return nil, fmt.Errorf("%s: no %s and %s around the inventory", cryptoInventoryFile, cryptoInventoryBegin, cryptoInventoryEnd)
	}

	listed := make(map[cryptoCall]bool)
	for line := range strings.Lines(table) {
		// A row is "| function | callees | …", so its cells follow the first
		// "|"; the header and the separator name no function in code.
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			continue
		}
		functions := inventoryCode.FindAllStringSubmatch(cells[1], -1)
		switch {
		case len(functions) == 0:
			continue
		case len(functions) > 1:
			return nil, fmt.Errorf("%s: a row names more than one function: %s", cryptoInventoryFile, line)
		}
		for _, callee := range inventoryCode.FindAllStringSubmatch(cells[2], -1) {
			call := cryptoCall{function: functions[0][1], callee: callee[1]}
			if listed[call] {
				return nil, fmt.Errorf("%s: %s → %s is listed twice", cryptoInventoryFile, call.function, call.callee)
			}
			listed[call] = true
		}
	}
	return listed, nil
}
