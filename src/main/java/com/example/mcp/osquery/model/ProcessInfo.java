package com.example.mcp.osquery.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;

public record ProcessInfo(
        @JsonProperty("pid") Long pId,
        @JsonProperty("name") String name,
        @JsonProperty("path") String path,
        @JsonProperty("cmdline") String commandLine,
        @JsonProperty("state") String state,
        @JsonProperty("uid") Long userId,
        @JsonProperty("gid") Long groupId,
        @JsonProperty("resident_size") Long memoryUsage,
        @JsonProperty("cpu_percent") Double cpuPercent,
        @JsonProperty("start_time") Long startTime,
        @JsonProperty("parent") Long parentPid
) {
  public String getFormattedMemory() {
    if (memoryUsage == null) return "N/A";
    return String.format("%.2f MB", memoryUsage / 1024.0 / 1024.0);
  }

  public String getStartTimeFormatted() {
    if (startTime == null) return "N/A";
    return Instant.ofEpochSecond(startTime).toString();
  }
}
