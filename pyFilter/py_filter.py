"""Main PyFilter module for monitoring logs and managing firewall rules."""
import glob
import json
import logging
import os
import re
import socket
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Tuple, Union

try:
    import geoip2.database
    import geoip2.errors
    from geoip2.database import Reader as GeoIPReader
except ImportError:
    geoip2 = None
    GeoIPReader = None

from .database import RedisConnection, SqliteConnection
from .exceptions import DatabaseConfigException


class PyFilter:
    """
    Main PyFilter class for monitoring log files and managing IP blacklisting.

    Monitors specified log files for failed authentication attempts and automatically
    blocks IP addresses using iptables/ip6tables when threshold is exceeded.
    """

    def __init__(self, file_path: str = "Config/config.json") -> None:
        """
        Initialize PyFilter with configuration.

        Args:
            file_path: Path to the configuration JSON file
        """
        config_path = Path(file_path)
        with config_path.open("r") as config:
            data = json.load(config)

        self.settings: Dict[str, Any] = data["settings"]
        self.log_settings: Dict[str, Any] = data["logging"]
        self.rules: Dict[str, Any] = data["settings"]["rules"]

        self.lock = threading.Lock()
        self.ip_blacklisted = False

        self.ip_dict: Dict[str, Dict[str, Dict[str, Any]]] = {key: {} for key in self.rules}
        self.regex: Dict[str, List[List[Union[Pattern[str], bool]]]] = {}

        # Database connection type annotation
        self.database_connection: Union[SqliteConnection, RedisConnection]

        # GeoIP reader
        self.reader: Optional[GeoIPReader] = None

        self._setup_logging()
        self._setup_regex()
        self._setup_database(data)

        if geoip2 is not None:
            geoip_path = Path("GeoLite2-Country.mmdb")
            if geoip_path.exists():
                self.reader = geoip2.database.Reader(str(geoip_path))
            else:
                self.logger.warning("GeoLite2-Country.mmdb not found, country lookup disabled")

    def _setup_logging(self) -> None:
        """Configure Python's standard logging module."""
        self.logger = logging.getLogger("PyFilter")
        self.logger.setLevel(logging.INFO)

        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_format = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
        console_handler.setFormatter(console_format)
        self.logger.addHandler(console_handler)

        # File handler if logging is active
        if self.log_settings.get("active", True):
            log_dir = Path(self.log_settings.get("directory", "Logs"))
            log_dir.mkdir(exist_ok=True)

            file_handler = logging.FileHandler(log_dir / "pyfilter.log")
            file_handler.setLevel(logging.INFO)
            file_format = logging.Formatter(
                "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
            )
            file_handler.setFormatter(file_format)
            self.logger.addHandler(file_handler)

    def read_files(self, log_file: str, pattern_type: str = "ssh") -> None:
        """
        Read and monitor log files for the specified regex pattern.

        Args:
            log_file: Log file path to be read and monitored
            pattern_type: String to select the rule from the config
        """
        self.logger.info(f"Checking {pattern_type.title()} logs")

        log_path = Path(log_file)

        while True:
            try:
                inode = log_path.stat().st_ino
                with log_path.open("r") as f:
                    while True:
                        where = f.tell()
                        line = f.readline()

                        if not line:
                            if inode != log_path.stat().st_ino:
                                break

                            time.sleep(1)
                            f.seek(where)
                            continue

                        for regex_pattern in self.regex[pattern_type]:
                            found = regex_pattern[0].findall(line)
                            if found:
                                self.filter(pattern_type, found[0], regex_pattern[1])

                        time.sleep(0.0001)  # Prevent CPU overload
            except Exception as e:
                self.logger.error(f"Error reading log file {log_file}: {e}")
                time.sleep(5)  # Wait before retrying

    def filter(
        self,
        pattern_type: str,
        found: Tuple[str, ...],
        instant_ban: bool
    ) -> None:
        """
        Filter IP addresses and check if they should be banned.

        Args:
            pattern_type: String to select the correct rule
            found: Matching regex tuple
            instant_ban: Whether to instantly ban the IP on this match
        """
        is_web_server = pattern_type in ("apache", "nginx")

        ip_address = found[not is_web_server]
        time_obj = datetime.strptime(
            found[is_web_server], self.rules[pattern_type]["time_format"]
        )

        if is_web_server and int(found[3]) not in self.rules[pattern_type]["http_status_blocks"]:
            return

        # Assume the request was this year if year is missing
        this_year = datetime.now().year
        if time_obj.year != this_year:
            time_obj = time_obj.replace(year=this_year)

        ip_type = self._check_ip(ip_address)

        # Try hostname resolution if not a valid IP
        if not ip_type:
            try:
                ip_address = socket.gethostbyname(ip_address)
                ip_type = self._check_ip(ip_address)
            except socket.gaierror:
                self.logger.warning(f"Could not resolve hostname: {ip_address}")
                return

        if ip_address in self.settings["ignored_ips"]:
            return

        if instant_ban:
            if self.database_connection.select(ip_address) is not None:
                return

            country = self._get_country(ip_address)
            country_log = f"The IP was from {country}." if country else ""

            log_msg = (
                f"IP: {ip_address} has been blacklisted and the firewall rules have been updated. "
                f"Acquired an instant ban via {pattern_type}. {country_log}\n"
            )

            self.logger.warning(log_msg.strip())
            return self.blacklist(ip_address, log_msg=log_msg, ip_type=ip_type, country=country)

        if ip_address not in self.ip_dict[pattern_type]:
            self.ip_dict[pattern_type][ip_address] = {"amount": 0, "last_request": None}

        self.check(ip_address, pattern_type, time_obj, ip_type)

    def check(
        self,
        ip_address: str,
        pattern_type: str,
        time_object: datetime,
        ip_type: str = "v4",
    ) -> None:
        """
        Check if requests are within threshold and add attempts accordingly.

        Args:
            ip_address: IP address string to potentially blacklist
            pattern_type: String which selects the correct dictionary for failed attempts
            time_object: Datetime object to check last request time
            ip_type: Differentiates between v4 and v6 protocols
        """
        old_time_object = self.ip_dict[pattern_type][ip_address]["last_request"]
        self.ip_dict[pattern_type][ip_address]["last_request"] = time_object

        if old_time_object is None:
            return

        time_since_request = (time_object - old_time_object).total_seconds()
        if time_since_request > self.settings["request_time"]:
            return  # Request too old, reset counter

        self.ip_dict[pattern_type][ip_address]["amount"] += 1

        if self.ip_dict[pattern_type][ip_address]["amount"] >= self.settings["failed_attempts"]:
            if self.database_connection.select(ip_address) is not None:
                return

            country = self._get_country(ip_address)
            country_log = f"The IP was from {country}." if country else ""

            failed_count = self.settings["failed_attempts"]
            log_msg = (
                f"IP: {ip_address} has been blacklisted and the firewall rules have been updated. "
                f"Acquired {failed_count} bad connections via {pattern_type}. {country_log}\n"
            )

            self.logger.warning(log_msg.strip())

            # Remove from tracking dict
            try:
                del self.ip_dict[pattern_type][ip_address]
            except KeyError:
                pass

            self.blacklist(ip_address, log_msg=log_msg, ip_type=ip_type, country=country)

    def blacklist(
        self,
        ip_address: str,
        save: bool = True,
        log_msg: str = "Unknown",
        ip_type: str = "v4",
        country: str = "",
    ) -> None:
        """
        Blacklist the IP address in iptables and save to database.

        Args:
            ip_address: IP address string to be blacklisted
            save: Whether to save the blacklisted IP to database
            log_msg: Reason why the IP has been banned
            ip_type: Differentiates between v4 and v6 protocols
            country: Country where the IP is from
        """
        iptables_cmd = "iptables" if ip_type == "v4" else "ip6tables"

        # Secure subprocess call with list instead of string
        try:
            subprocess.run(
                [iptables_cmd, "-I", "INPUT", "-s", ip_address, "-j", self.settings["deny_type"]],
                check=True,
                capture_output=True,
                text=True,
            )
            self.ip_blacklisted = True
            self.logger.info(f"Successfully blacklisted {ip_address}")
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to blacklist {ip_address}: {e.stderr}")
            return

        if save:
            with self.lock:
                self.database_connection.insert(ip_address, log_msg, country)

    def make_persistent(self, loop: bool = True) -> None:
        """
        Save blacklisted IP addresses using iptables-save for reload on start.

        Args:
            loop: Whether to run continuously or just once
        """
        while True:
            if self.ip_blacklisted:
                self.logger.info("Saving newly blacklisted IPs!")

                for extension, command in (("v4", "iptables-save"), ("v6", "ip6tables-save")):
                    config_dir = Path("Config")
                    config_dir.mkdir(exist_ok=True)
                    blacklist_file = config_dir / f"blacklist.{extension}"

                    try:
                        with blacklist_file.open("w") as f:
                            subprocess.run([command], stdout=f, check=True)
                    except subprocess.CalledProcessError as e:
                        self.logger.error(f"Failed to save {extension} rules: {e}")

                self.ip_blacklisted = False

            if not loop:
                return

            time.sleep(300)

    def monitor_redis(self) -> None:
        """Monitor redis for bans added from other PyFilter systems."""
        self.check_redis()

        while True:
            for ip_address, server_name in self.database_connection.get_bans():
                self._redis_ban(server_name, ip_address)

            time.sleep(self.database_connection.check_time)

    def check_redis(self) -> None:
        """Check all previous bans and add them on startup."""
        for server_name, ip_address in self.database_connection.scan():
            self._redis_ban(server_name, ip_address)

    def _redis_ban(self, server_name: str, ip_address: str) -> None:
        """
        Ban and log IPs found via redis.

        Args:
            server_name: Name of the server which banned the IP
            ip_address: IP to be banned
        """
        country = self._get_country(ip_address)
        country_log = f"The IP was from {country}." if country else ""

        log_message = f"Found IP: {ip_address} from server: {server_name} - Blacklisting. {country_log}"
        self.logger.info(log_message)

        ip_type = self._check_ip(ip_address)
        self.blacklist(ip_address, False, ip_type=ip_type)

    def _get_country(self, ip_address: str) -> str:
        """
        Get country name for an IP address using GeoIP2.

        Args:
            ip_address: IP address to lookup

        Returns:
            Country name or empty string if not found
        """
        if geoip2 is None or self.reader is None:
            return ""

        try:
            return self.reader.country(ip_address).country.name or "unknown"
        except (geoip2.errors.AddressNotFoundError, AttributeError):
            return "unknown"

    def _setup_regex(self) -> None:
        """Set up the needed regex patterns from configuration."""
        self.regex = {}
        for key in self.ip_dict:
            self.regex[key] = []
            for regex in self.rules[key]["regex_patterns"]:
                instant_ban = False

                if not isinstance(regex, str):
                    if isinstance(regex[1], str):
                        # Substitute URLs or other patterns
                        regex = regex[0].format("|".join(self.rules[key][regex[1]]))
                    elif isinstance(regex[1], bool):
                        regex = regex[0]
                        instant_ban = True

                self.regex[key].append([re.compile(regex), instant_ban])

    def _setup_database(self, data: Dict[str, Any]) -> None:
        """
        Set up the database object needed for PyFilter.

        Args:
            data: Dictionary from config.json with storage method details
        """
        db_type = self.settings["database"]

        if db_type == "sqlite":
            self.database_connection = SqliteConnection(data["sqlite"])
        elif db_type == "redis":
            self.database_connection = RedisConnection(data["redis"])
        else:
            raise DatabaseConfigException("Database must be redis or sqlite!")

    def _check_ip(self, ip_address: str, last: bool = False) -> Union[str, bool]:
        """
        Check if the given IP is v4 or v6.

        Args:
            ip_address: The IP string to be checked
            last: Base case to stop recursion

        Returns:
            "v4", "v6", or False if invalid
        """
        ip_type = (socket.AF_INET, "v4") if not last else (socket.AF_INET6, "v6")
        try:
            socket.inet_pton(ip_type[0], ip_address)
            return ip_type[1]
        except OSError:
            if last:
                return False
            return self._check_ip(ip_address, True)

    def run(self) -> None:
        """Create and start threads needed for PyFilter to run."""
        # Restore iptables rules on startup if configured
        if self.settings["reload_iptables"]:
            for extension, command in (("v4", "iptables-restore"), ("v6", "ip6tables-restore")):
                ip_file = Path(f"Config/blacklist.{extension}")
                if not ip_file.exists():
                    continue

                self.logger.info(f"Updating firewall rules ({extension})!")
                try:
                    with ip_file.open() as f:
                        subprocess.run([command], stdin=f, check=True)
                except subprocess.CalledProcessError as e:
                    self.logger.error(f"Failed to restore {extension} rules: {e}")

        threads: List[threading.Thread] = []

        # Create monitoring threads for each log file
        for key in self.rules:
            log_files_pattern = self.rules[key]["log_files"]

            if not log_files_pattern:
                self.logger.warning(f"No log files pattern to check within rule: {key.title()}")
                continue

            for log_file in glob.glob(log_files_pattern):
                if not Path(log_file).is_file():
                    self.logger.warning(f"File {log_file} could not be found")
                    continue

                thread = threading.Thread(
                    target=self.read_files,
                    args=(log_file, key),
                    name=key,
                    daemon=True,
                )
                threads.append(thread)

        # Add persistent save thread
        persistent_thread = threading.Thread(
            target=self.make_persistent,
            name="persistent",
            daemon=True,
        )
        threads.append(persistent_thread)

        # Start all threads
        for thread in threads:
            thread.start()

        # Monitor redis if enabled
        if self.settings["database"] == "redis" and self.database_connection.sync_active:
            self.monitor_redis()
        elif threads:
            threads[0].join()  # Keep main thread open
