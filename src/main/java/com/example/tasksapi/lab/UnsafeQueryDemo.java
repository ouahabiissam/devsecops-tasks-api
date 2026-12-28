package com.example.tasksapi.lab;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * LAB ONLY — DO NOT MERGE INTO main OR DEPLOY.
 * Isolated demonstration class containing an intentional SQL injection flaw
 * to verify Semgrep SAST detection (Partie 4).
 */
public class UnsafeQueryDemo {

    public List<String> findTitlesUnsafe(Connection connection, String userInput) throws SQLException {
        List<String> titles = new ArrayList<>();
        // INTENTIONAL SAST FLAW: string concatenation passed to JDBC Statement.executeQuery
        String query = "SELECT title FROM tasks WHERE title = '" + userInput + "'";
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery(query)) {
            while (rs.next()) {
                titles.add(rs.getString("title"));
            }
        }
        return titles;
    }
}
