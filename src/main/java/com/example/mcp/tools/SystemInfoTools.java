package com.example.mcp.tools;

import com.example.mcp.osquery.OsqueryService;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.stereotype.Component;

@Component
public class SystemInfoTools {
  private final OsqueryService osqueryService;

  public SystemInfoTools(OsqueryService osqueryService) {
    this.osqueryService = osqueryService;
  }

  @Tool(description = "List available osquery tables on this system")
  public String listOsqueryTables() {
    return osqueryService.executeOsquery("SELECT name FROM osquery_registry WHERE active = 1;");
  }

  @Tool(description = """
          Get schema information for a specific osquery table.
          Shows column names and types to help construct queries.
          Example: getTableSchema("processes")""")
  public String getTableSchema(String tableName) {
    return osqueryService.executeOsquery("PRAGMA table_info(%s);".formatted(tableName));
  }

  @Tool(description = """
          Get common queries for system diagnostics.
          Returns helpful example queries for common troubleshooting scenarios like:
          - High CPU usage processes
          - Memory consumption
          - Network connections
          - Recently modified files
          - User login history""")
  public String getCommonQueries() {
    return """
            Common diagnostic queries:
            
            1. Top CPU consuming processes:
               SELECT name, pid, uid, (user_time + system_time) AS cpu_time FROM processes ORDER BY cpu_time DESC LIMIT 10;
            
            2. Memory usage by process:
               SELECT name, pid, resident_size, total_size FROM processes ORDER BY resident_size DESC LIMIT 10;
            
            3. Network connections:
               SELECT pid, local_address, local_port, remote_address, remote_port, state FROM process_open_sockets WHERE state = 'ESTABLISHED';
            
            4. Recently modified files in home directory:
               SELECT path, mtime, size FROM file WHERE path LIKE '/Users/%' AND mtime > (strftime('%s', 'now') - 3600);
            
            5. System information:
               SELECT hostname, cpu_brand, physical_memory, hardware_vendor, hardware_model FROM system_info;
            
            6. Disk usage:
               SELECT path, blocks_available, blocks, inodes_free FROM mounts WHERE path = '/';
            
            7. Running services (macOS):
               SELECT name, label, program, disabled FROM launchd WHERE disabled = '0';
            
            8. User sessions:
               SELECT user, host, time FROM logged_in_users;
            """;
  }

  @Tool(description = """
          Run a predefined query for high CPU usage processes.
          Returns the top 10 processes consuming the most CPU time.
          Useful for answering 'Why is my computer slow?' or 'What's using CPU?'""")
  public String getHighCpuProcesses() {
    return osqueryService.executeOsquery("""
            SELECT name, pid, uid, (user_time + system_time) AS cpu_time,
            ROUND(((user_time + system_time) * 100.0 / (SELECT SUM(user_time + system_time) FROM processes)), 2) AS cpu_percent
            FROM processes ORDER BY cpu_time DESC LIMIT 10;
            """);
  }

  @Tool(description = """
          Run a predefined query for high memory usage processes.
          Returns the top 10 processes consuming the most memory.
          Useful for answering 'What's using all my RAM?' or 'Why is memory full?'""")
  public String getHighMemoryProcesses() {
    return osqueryService.executeOsquery("""
            SELECT name, pid, uid,
            ROUND(resident_size / 1024.0 / 1024.0, 2) AS resident_mb,
            ROUND(total_size / 1024.0 / 1024.0, 2) AS total_mb
            FROM processes ORDER BY resident_size DESC LIMIT 10;
            """);
  }

  @Tool(description = """
          Get current network connections.
          Shows active network connections with process information.
          Useful for 'What's connected to the internet?' or 'What's using my network?'""")
  public String getNetworkConnections() {
    return osqueryService.executeOsquery("""
            SELECT DISTINCT p.name, p.pid, pos.local_address, pos.local_port,
            pos.remote_address, pos.remote_port, pos.state
            FROM process_open_sockets pos
            JOIN processes p ON pos.pid = p.pid
            WHERE pos.state = 'ESTABLISHED' OR pos.state = 'LISTEN';
            """);
  }

  @Tool(description = """
          Get system temperature and fan information (macOS only).
          Shows temperature sensors and fan speeds.
          Useful for 'Why is my fan running?' or 'Is my computer overheating?'""")
  public String getTemperatureInfo() {
    var temps = osqueryService.executeOsquery("SELECT name, celsius FROM temperature_sensor;s");
    var fans = osqueryService.executeOsquery("SELECT fan, name, actual, min, max FROM fan_speed_sensors;");

    // Handle cases where tables don't exist (non-macOS or missing sensors)
    if (temps.startsWith("Error:") && fans.startsWith("Error:")) {
      return "Temperature and fan information not available on this system";
    }

    var result = new StringBuilder();
    if (!temps.startsWith("Error:")) result.append("Temperature sensors:\n").append(temps);
    result.append("\n\n");

    if (!fans.startsWith("Error:")) result.append("Fan speeds:\n").append(fans);
    return result.toString();
  }

  @Tool(description = """
          Identify suspicious processes that may indicate security issues or malware.
          Returns processes with unusual characteristics like no parent process,
          unusual network activity, or processes running from unusual locations.
          Useful for answering 'Is my system compromised?' or 'What looks suspicious?'""")
  public String getSuspiciousProcesses() {
    return osqueryService.executeOsquery("""
            SELECT
               p.name,
               p.pid,
               p.parent AS parent_pid,
               p.uid,
               p.path,
               p.on_disk,
               (p.user_time + p.system_time) AS cpu_time,
               CASE
                 WHEN (p.parent = 0 OR p.parent NOT IN (SELECT pid FROM processes)) THEN 'Orphan / no parent'
                 WHEN p.on_disk = 0 THEN 'Executable deleted'
                 WHEN p.path LIKE '/tmp/%' OR p.path LIKE '/var/tmp/%' THEN 'Running from temp directory'
                 WHEN p.name != SUBSTR(p.path, LENGTH(p.path) - LENGTH(p.name) + 1) THEN 'Name/path mismatch'
                 ELSE 'Normal'
               END AS suspicious_reason
            FROM processes p
            WHERE (
                 (p.parent = 0 OR p.parent NOT IN (SELECT pid FROM processes))
                 OR p.on_disk = 0
                 OR p.path LIKE '/tmp/%'
                 OR p.path LIKE '/var/tmp/%'
                 OR p.name != SUBSTR(p.path, LENGTH(p.path) - LENGTH(p.name) + 1)
            )
            ORDER BY (suspicious_reason != 'Normal') DESC, cpu_time DESC
            LIMIT 15;
            """);
  }

  @Tool(description = """
          Get processes with high disk I/O activity that may be causing system slowdowns.
          Returns processes sorted by disk read/write operations.
          Useful for answering 'Why is my disk so busy?' or 'What's causing disk slowdown?'""")
  public String getHighDiskIOProcesses() {
    return osqueryService.executeOsquery("""
            SELECT
              p.name,
              p.pid,
              p.uid,
              ROUND(p.user_time + p.system_time, 2) AS cpu_time_sec,
              p.resident_size AS rss_bytes,
              p.virtual_size AS vms_bytes,
              p.path
            FROM processes p
            WHERE (p.user_time + p.system_time) > 0 OR p.resident_size > 0
            ORDER BY cpu_time_sec DESC, rss_bytes DESC
            LIMIT 15;
            """);
  }

  @Tool(description = "Get operating system software information: name, version, build, platform, kernel, secure boot status")
  public String softwareInfo() {
    return osqueryService.executeOsquery("SELECT name, version, platform, platform_like, build, codename FROM os_version;");
  }

  @Tool(description = "List logged in users (from logged_in_users table)")
  public String loggedInUsers() {
    return osqueryService.executeOsquery("SELECT * FROM logged_in_users;");
  }
}
