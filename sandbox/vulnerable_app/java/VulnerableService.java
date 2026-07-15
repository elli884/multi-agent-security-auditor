package com.example.vulnerable;

import java.io.*;
import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Optional;

public class VulnerableService {

    public String apiKey = "sk-java-hardcoded-secret-key-12345";
    private static final String PASSWORD = "admin_password_123";

    public void runCommand(String userInput) throws IOException {
        Runtime.getRuntime().exec("sh -c echo " + userInput);
    }

    public void queryUser(String userId, Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE id = '" + userId + "'");
    }

    public Object deserialize(byte[] data) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        return ois.readObject();
    }

    public void handleError() {
        try {
            riskyOperation();
        } catch (Exception e) {
        }
    }

    public void logError(Exception e) {
        e.printStackTrace();
    }

    public void debug() {
        System.out.println("Debug: " + PASSWORD);
    }

    public void waitFor() throws InterruptedException {
        Thread.sleep(5000);
    }

    public Optional<String> getName(Optional<String> value) {
        return Optional.of(value.get());
    }

    public String buildMessage() {
        String result = "";
        for (int i = 0; i < 1000; i++) {
            result += "item-" + i;
        }
        return result;
    }

    public BigDecimal badMoney() {
        return new BigDecimal(19.99);
    }

    private static final java.text.SimpleDateFormat DATE_FMT =
        new java.text.SimpleDateFormat("yyyy-MM-dd");

    private void riskyOperation() {
        throw new RuntimeException("boom");
    }

    // TODO fix this later
    public ArrayList loadItems() {
        return new ArrayList();
    }
}
