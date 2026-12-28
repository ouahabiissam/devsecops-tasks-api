package com.example.tasksapi.lab;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * LAB ONLY — Remediated version of the SQL injection demo (Partie 4).
 * Uses a parameterized PreparedStatement instead of string concatenation.
 */
public class UnsafeQueryDemo {

    public List<String> findTitlesSafe(Connection connection, String userInput) throws SQLException {
        List<String> titles = new ArrayList<>();
        String query = "SELECT title FROM tasks WHERE title = ?";
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setString(1, userInput);
            try (ResultSet rs = statement.executeQuery()) {
                while (rs.next()) {
                    titles.add(rs.getString("title"));
                }
            }
        }
        return titles;
    }
}
