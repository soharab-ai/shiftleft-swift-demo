import UIKit
import Foundation
import SQLite3

// Common Database Class
class DatabaseManager {
    static let shared = DatabaseManager()
    private var db: OpaquePointer?
    
    private init() {
        openDatabase()
    }
    
    private func openDatabase() {
        let dbPath = getDatabasePath()
        if sqlite3_open(dbPath, &db) == SQLITE_OK {
            print("Database opened successfully")
        } else {
            print("Failed to open database")
        }
    }
    
    private func getDatabasePath() -> String {
        let paths = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true)
        let documentsDirectory = paths[0]
        return "\(documentsDirectory)/app_database.sqlite"
    }
    
    // query is not parameterized, any dynamic parts of it are likely to allow SQL injection
    func executeQuery(_ query: String) -> Bool {
        var statement: OpaquePointer?
        if sqlite3_prepare_v2(db, query, -1, &statement, nil) == SQLITE_OK {
            let result = sqlite3_step(statement)
            sqlite3_finalize(statement)
            return result == SQLITE_DONE
        }
        return false
    }
    
    func closeDatabase() {
        if db != nil {
            sqlite3_close(db)
            db = nil
        }
    }
}
