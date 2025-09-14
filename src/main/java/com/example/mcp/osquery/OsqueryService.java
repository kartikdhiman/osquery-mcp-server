package com.example.mcp.osquery;

import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/**
 * Simple service to execute osquery SQL statements using the installed
 * `osqueryi` shell. It invokes: osqueryi --json "<sql>;" and parses the JSON
 * array of row objects.
 */
@Service
public class OsqueryService {
  private static final Logger log = LoggerFactory.getLogger(OsqueryService.class);

  private static long executionTime(long startTime) {
    return System.currentTimeMillis() - startTime;
  }

  @PostConstruct
  public void checkOsqueryAvailable() {
    try {
      ProcessBuilder pb = new ProcessBuilder("osqueryi", "--version");
      Process p = pb.start();

      boolean completed = p.waitFor(5, TimeUnit.SECONDS);
      if (!completed) {
        p.destroyForcibly();
        log.error("Osquery version check timed out after 5 seconds");
        return;
      }
      int exitCode = p.exitValue();
      if (exitCode == 0) {
        String version;
        try (var reader = p.inputReader()) {
          version = reader.lines().collect(Collectors.joining("\n")).trim();
        }
        log.info("Osquery is available: {}", version);
      } else {
        log.error("Osquery check failed with exit code: {}", exitCode);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      log.error("Osquery version check was interrupted", e);
    } catch (Exception e) {
      log.error("Osquery is not available. Please install osquery: https://osquery.io/downloads/", e);
    }
  }

  public String executeOsquery(String sql) {
    log.debug("Executing osquery SQL: {}", sql);
    long startTime = System.currentTimeMillis();

    try {
      var pb = new ProcessBuilder("osqueryi", "--json", sql);
      var process = pb.start();
      String result;
      try (var reader = process.inputReader()) {
        result = reader.lines().collect(Collectors.joining("\n"));
      }
      var exited = process.waitFor(30, TimeUnit.SECONDS);
      if (!exited) {
        process.destroyForcibly();
        log.error("Query timed out after 30 seconds: {}", sql);
        return "Error: Query execution timed out after 30 seconds";
      }

      int exitCode = process.exitValue();
      if (exitCode != 0) {
        String errorOutput;
        try (var errorReader = process.errorReader()) {
          errorOutput = errorReader.lines().collect(Collectors.joining("\n"));
        }
        log.error("Osquery exited with code {} after {}ms. Error: {}", exitCode, executionTime(startTime), errorOutput);
        return "Error: " + errorOutput;
      }

      log.debug("Query completed successfully in {}ms, returned {} bytes", executionTime(startTime), result.length());
      return result;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      log.error("Query interrupted after {}ms: {}", executionTime(startTime), sql, e);
      return "Error: Query execution was interrupted";
    } catch (Exception e) {
      log.error("Failed to execute osquery after {}ms: {}", executionTime(startTime), sql, e);
      return "Error: " + e.getMessage();
    }
  }
}
