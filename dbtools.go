package dbtools

import (
	"bufio"
	"database/sql"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/elliotchance/sshtunnel"

	_ "github.com/lib/pq"
)

//Connection parameters for the DMHS production database
//const (
//	host = "127.0.0.1"
//	//port     = 5499
//	user     = "warnicksm"
//	password = "today"
//	dbname   = "dmhs"
//)

// Connection parameters for the INT DMHSL database
const (
	host = "127.0.0.1"
	//port     = 5498
	user     = "warnicksm"
	password = "******"
	dbname   = "dmhsl"
)

func checkErr(err error) {
	if err != nil {
		panic(err)
	}
}
func usage() {
	fmt.Println("delete_packets - Delete a list of CM packets")
	fmt.Println("usage:")
	fmt.Println("./delete_packets <DHD ticket number> <admin username> <database port>")
	fmt.Println("for example:")
	fmt.Println("./delete_packets DHD-10205 scott.warnick 5499")
	fmt.Println("----------------------------------------------------------------------------------")
	fmt.Println("The database port must match the one specified in your SSH tunnel on the appropriate bastion host")
}

func ConvertPort(portString string) int {
	//fmt.Printf("portString = %s\n", portString)
	var port int
	myport, err := strconv.Atoi(portString)
	if err == nil {
		//fmt.Printf("%T, %v\n", myport, myport)
		port = myport
	} else {
		fmt.Println(err)
		port = 0
	}
	return port
}

// func BuildConnectString(db_flag string, dbport int) (psqlinfo string) {
func BuildConnectString(dbflag string, dbport int) (psqlInfo string) {

	var (
		host     string
		port     int
		user     string
		password string
		dbname   string
	)

	switch {
	case dbflag == "PROD":
		//Connection parameters for the DMHS production database
		host = "127.0.0.1"
		port = dbport
		user = "warnicksm"
		password = "******"
		dbname = "dmhs"
	case dbflag == "INT":
		//Connection parameters for the INT DMHSL database
		host = "127.0.0.1"
		port = dbport
		user = "warnicksm"
		password = "******"
		dbname = "dmhsl"
	case dbflag == "PP":
		//Connection parameters for the pre-prod DMHS database
		host = "127.0.0.1"
		port = dbport
		user = "warnicksm"
		password = "******"
		dbname = "dmhs"
	case dbflag == "UAT":
		//Connection parameters for the pre-prod DMHS database
		host = "127.0.0.1"
		port = dbport
		user = "warnicksm"
		password = "******"
		dbname = "dmhs"
	}

	psqlInfo = fmt.Sprintf("host=%s port=%d user=%s "+
		"password=%s dbname=%s sslmode=disable",
		host, port, user, password, dbname)
	//fmt.Println(psqlInfo)
	return
}

func SetupSSHTunnel(dbflag string, port string) *sshtunnel.SSHTunnel {
	var outerTunnel *sshtunnel.SSHTunnel

	// Setup the tunnel, but do not yet start it yet.
	if dbflag == "PROD" {
		tunnel, err := sshtunnel.NewSSHTunnel(
			"ec2-user@52.61.50.168", //user and host on jump server
			sshtunnel.PrivateKeyFile("d:/users/warnicksm/keys/DMHSProd.pem"), //private key
			"pg-prod01.cgv51i6rmhjz.us-gov-west-1.rds.amazonaws.com:5432",    //host and remote port on target server
			"5499", //local port to forward
		)
		if err != nil {
			fmt.Printf("Error setting up SSH tunnel for prod %s\n", err)
			return nil
		}
		// You can provide a logger for debugging, or remove this line to
		// make it silent.
		tunnel.Log = log.New(os.Stdout, "", log.Ldate|log.Lmicroseconds)
		outerTunnel = tunnel
	}
	if dbflag == "PP" {
		tunnel, err := sshtunnel.NewSSHTunnel(
			"ec2-user@96.127.90.180", //user and host on jump server
			sshtunnel.PrivateKeyFile("d:/users/warnicksm/keys/PreProduction.pem"), //private key
			"pg-preprod-v2.c7gmjnmgk0gh.us-gov-west-1.rds.amazonaws.com:5432",     //host and remote port on target server
			"5498", //local port to forward
		)
		if err != nil {
			fmt.Printf("Error setting up SSH tunnel for preprod %s\n", err)
			return nil
		}
		// You can provide a logger for debugging, or remove this line to
		// make it silent.
		tunnel.Log = log.New(os.Stdout, "", log.Ldate|log.Lmicroseconds)
		outerTunnel = tunnel
	}
	if dbflag == "UAT" {
		tunnel, err := sshtunnel.NewSSHTunnel(
			"ec2-user@52.61.80.7", //user and host on jump server
			sshtunnel.PrivateKeyFile("d:/users/warnicksm/keys/UserAcceptanceTesting.pem"), //private key
			"pg-uat-v3.c7gmjnmgk0gh.us-gov-west-1.rds.amazonaws.com:5432",                 //host and remote port on target server
			"5496", //local port to forward
		)
		if err != nil {
			fmt.Printf("Error setting up SSH tunnel for UAT %s\n", err)
			return nil
		}
		// You can provide a logger for debugging, or remove this line to
		// make it silent.
		tunnel.Log = log.New(os.Stdout, "", log.Ldate|log.Lmicroseconds)
		outerTunnel = tunnel
	}
	if dbflag == "INT" {
		tunnel, err := sshtunnel.NewSSHTunnel(
			"warnicksm@3.222.187.198", //user and host on jump server
			sshtunnel.PrivateKeyFile("d:/users/warnicksm//keys/scott_warnick_private_key_desktop_v3.pem"), //private key
			"pgl.int.dmhscarec2test.com:5432", //host and remote port on target server
			"5495",                            //local port to forward
		)
		if err != nil {
			fmt.Printf("Error setting up SSH tunnel for UAT %s\n", err)
			return nil
		}
		// You can provide a logger for debugging, or remove this line to
		// make it silent.
		tunnel.Log = log.New(os.Stdout, "", log.Ldate|log.Lmicroseconds)
		outerTunnel = tunnel
	}
	return outerTunnel
}

// Get packet ID's from stdin and store them in a slice of strings
func InputPacketLists() (packetString string, quotedString string) {
	scanner := bufio.NewScanner(os.Stdin)

	count := 0
	var packetList []string
	var quotedList []string

	for {
		fmt.Print("Enter a packet ID (return to stop): ")
		// reads user input until \n by default
		scanner.Scan()
		// Holds the string that was scanned
		count++
		line := scanner.Text()
		if len(line) > 0 {
			line = strings.TrimSpace(line)
			//fmt.Printf("Line %d: %s\n", count, line)
			packetList = append(packetList, line)
			quotedList = append(quotedList, fmt.Sprintf("'%s'", line))
		} else {
			// exit if user entered an empty string
			break
		}

	}

	// handle error
	if scanner.Err() != nil {
		fmt.Println("Error while reading packet ID from console")
		os.Exit(1)
	}
	if len(packetList) == 0 {
		fmt.Println("You have not entered any packets so I have nothing to do and I'm quitting")
		os.Exit(0)
	}

	// Strip the final comma
	packetString = strings.Join(packetList, ",\n")
	//fmt.Println(packetString)
	quotedString = strings.Join(quotedList, ",\n")
	//fmt.Println(quotedString)

	return
}

func BuildPacketLists() (packetString string, quotedString string) {
	file, err := os.Open("packetlist.txt")
	if err != nil {
		fmt.Println("Error opening file:", err)
		os.Exit(1)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	count := 0
	var packetList []string
	var quotedList []string

	for scanner.Scan() {
		count++
		line := scanner.Text()
		//fmt.Printf("line length = %d\n", len(line))
		//Changed from len(line) > 0 to len(line) > 2 to account for blank linkes, as opposed to empty lines.
		//On Linux a blank line is at least 1 character long because it has an end of line character.
		//On Windows a blank line is two characters long, <CR><LF>
		if len(line) > 2 {
			line = strings.TrimSpace(line)
			//fmt.Printf("Line %d: %s\n", count, line)
			packetList = append(packetList, line)
			quotedList = append(quotedList, fmt.Sprintf("'%s'", line))
		}
	}

	// Strip the final comma
	packetString = strings.Join(packetList, ",\n")
	//fmt.Println(packetString)
	quotedString = strings.Join(quotedList, ",\n")
	return
}

func BuildVendorQuery(packetString string) (vendorQuery string) {
	query := `select vendorpacketid, vendorid, deletedutc
from packets
where vendorpacketid in (`
	//fmt.Println(query)
	vendorQuery = query + packetString + ")\n"
	return

}
func GetVendorList(db *sql.DB, vendorquery string) (vendorlist []int) {

	const layoutUS = "January 2, 2006"

	query := vendorquery
	//fmt.Println(query)
	var packetid int
	var vendorid int
	var deletedutc sql.NullTime
	//var deletedDate string

	rows, err := db.Query(query)
	if err != nil {
		// handle this error better than this
		panic(err)
	}
	defer rows.Close()

	//fmt.Printf("%10s %-10s -%10s\n", "packet", "vendor", "deletedutc")

	count := 0
	//var vendorlist = []int

	for rows.Next() {
		//Scan the current returned row
		err = rows.Scan(&packetid, &vendorid, &deletedutc)
		if err != nil {
			panic(err)
		}
		//if !deletedutc.Valid {
		//There is a null deletedutc if the packet has not been deleted
		//deletedDate = "null"
		//fmt.Println(deletedDate)
		//} else {
		//deletedDate = deletedutc.Time.Format(layoutUS)
		//fmt.Println(deletedDate)
		//}
		count++
		vendorlist = append(vendorlist, vendorid)
		//fmt.Printf("%10d %-10d", packetid, vendorid)
	}
	return
}

func ShowPacketlistStatusVendorPID(db *sql.DB, packetString string) {

	const layoutUS = "January 2, 2006"
	query := `select p.vendorpacketid, p.vendorid, v.packagestatus, p.deletedutc
	from packets p
	join vlpackagestatuses v on p.packagestatusid = v.packagestatusid`

	whereclause := fmt.Sprintf(" where vendorpacketid in (\n%s\n)", packetString)
	//andclause := fmt.Sprintf("\n and vendorid = %d", vendorid)

	query = query + whereclause
	//query = query + whereclause + andclause

	//fmt.Println(query)
	rows, err := db.Query(query)
	if err != nil {
		// handle this error better than this
		panic(err)
	}
	defer rows.Close()

	//print the header
	fmt.Printf("%4s %-12s %-12s  %-12s %s\n", "nbr", "packetid", "vendorid", "pkg status", "deleted date")

	count := 0
	for rows.Next() {
		var displaypacketid string
		var vendorid int
		var deletedutc sql.NullTime
		var deletedDate string
		var packagestatus string

		//Scan the current returned row
		err = rows.Scan(&displaypacketid, &vendorid, &packagestatus, &deletedutc)
		if err != nil {
			panic(err)
		}
		if !deletedutc.Valid {
			//There is a null deletedutc if the packet has not been deleted
			deletedDate = "null"
			//fmt.Println(deletedDate)
		} else {
			deletedDate = deletedutc.Time.Format(layoutUS)
			//fmt.Println(deletedDate)
		}

		count++
		fmt.Printf("%4d %-12s %-12d  %-12s %s \n", count, displaypacketid, vendorid, packagestatus, deletedDate)
	}
}

func ShowPacketlistStatusDisplayPID(db *sql.DB, quotedString string) {

	const layoutUS = "January 2, 2006"
	query := `select p.displaypacketid, p.vendorid, v.packagestatus, p.deletedutc
from packets p
join vlpackagestatuses v on v.packagestatusid = p.packagestatusid`

	whereclause := fmt.Sprintf(" where displaypacketid in (\n%s\n)", quotedString)
	//andclause := fmt.Sprintf("\n and vendorid = %d", vendorid)

	query = query + whereclause
	//query = query + whereclause + andclause

	//fmt.Println(query)
	rows, err := db.Query(query)
	if err != nil {
		// handle this error better than this
		panic(err)
	}
	defer rows.Close()

	//print the header
	fmt.Printf("%4s %-12s %-12s  %-12s %s\n", "nbr", "packetid", "vendorid", "pkg status", "deleted date")

	count := 0
	for rows.Next() {
		var displaypacketid string
		var vendorid int
		var deletedutc sql.NullTime
		var deletedDate string
		var packagestatus string

		//Scan the current returned row
		err = rows.Scan(&displaypacketid, &vendorid, &packagestatus, &deletedutc)
		if err != nil {
			panic(err)
		}
		if !deletedutc.Valid {
			//There is a null deletedutc if the packet has not been deleted
			deletedDate = "null"
			//fmt.Println(deletedDate)
		} else {
			deletedDate = deletedutc.Time.Format(layoutUS)
			//fmt.Println(deletedDate)
		}

		count++
		fmt.Printf("%4d %-12s %-12d  %-12s %s \n", count, displaypacketid, vendorid, packagestatus, deletedDate)

	}

}

// isAllOneElement checks if all elements in the slice are equal.
func IsAllOneElement[T comparable](list []T) bool {
	if len(list) < 1 {
		return true
	}

	for i := 1; i < len(list); i++ {
		if list[i] != list[0] {
			return false
		}
	}

	return true
}

// /buildDeleteQuery - Build the query to delete a list of packets
// In: ticket number e.g. DHD-10036
// In: comma-separated list of packet ID's
func BuildDeleteQuery(ticket string, adminuser string, packetString string) string {
	query := fmt.Sprintf(`select soft_delete_cm_packet(packetuid, '%s', 'Deleting packet at DDs request -%s')
from packets
where vendorpacketid in (%s 
)
and deletedutc is null;`, adminuser, ticket, packetString)
	//	fmt.Print(query)
	fmt.Println()
	return query
}

// /buildUndeleteQuery - Build the query to undelete a list of packets
// In: comma-separated list of packet ID's
func BuildUndeleteQuery(packetString string) string {
	query := fmt.Sprintf(`update packets set deletedutc = null
where vendorpacketid in (%s
);`, packetString)
	//	fmt.Print(query)
	fmt.Println()
	return query
}

func DeletePackets(db *sql.DB, query string) int64 {
	result, err := db.Exec(query)
	if err != nil {
		panic(err)
	}
	numRows, err := result.RowsAffected()
	return numRows
}

func UndeletePackets(db *sql.DB, query string) int64 {
	result, err := db.Exec(query)
	if err != nil {
		panic(err)
	}
	numRows, err := result.RowsAffected()
	if err != nil {
		panic(err)
	}
	return numRows
}

func Confirm(s string, tries int) bool {
	r := bufio.NewReader(os.Stdin)

	for ; tries > 0; tries-- {
		fmt.Printf("%s [y/n]: ", s)

		res, err := r.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}

		// Empty input (i.e. "\n")
		if len(res) < 2 {
			continue
		}

		return strings.ToLower(strings.TrimSpace(res))[0] == 'y'
	}

	return false
}

func GetMode(s string) string {
	r := bufio.NewReader(os.Stdin)
	var result string
	for {
		fmt.Printf("%s [t/r]: ", s)

		res, err := r.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}

		// Empty input (i.e. "\n")
		if len(res) < 2 {
			continue
		}
		result = strings.ToLower(strings.TrimSpace(res))
		if result == "r" || result == "t" {
			break
		}
	}
	return result
}
