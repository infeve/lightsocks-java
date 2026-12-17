package com.lightsocks.socks5.util;

import java.io.FileInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Properties;
import java.util.logging.Logger;

public class ConfigUtil {

	private static final Logger s_logger = Logger.getLogger(ConfigUtil.class
			.getName());

	private static final String[] VALUE_OPTIONS = { "-c", "-s", "-p", "-k",
			"-i", "-l", "-m" };

	private final HashMap<String, String> values = new HashMap<String, String>();

	public void parseConfig(String[] args) {
		if (args != null) {
			for (int i = 0; i < args.length; i++) {
				String arg = args[i];
				if (arg == null || arg.length() == 0) {
					continue;
				}
				int eq = arg.indexOf('=');
				if (eq > 0) {
					values.put(arg.substring(0, eq), arg.substring(eq + 1));
				} else if (isValueOption(arg) && i + 1 < args.length
						&& args[i + 1] != null && !args[i + 1].startsWith("-")) {
					values.put(arg, args[++i]);
				} else {
					values.put(arg, arg);
				}
			}
		}
		loadProperties();
	}

	public String getValue(String key) {
		return values.get(key);
	}

	private boolean isValueOption(String option) {
		for (String valueOption : VALUE_OPTIONS) {
			if (valueOption.equals(option)) {
				return true;
			}
		}
		return false;
	}

	private void loadProperties() {
		Properties props = null;
		String configPath = values.get("-c");
		if (configPath != null) {
			props = loadFromFile(new File(configPath));
			if (props == null) {
				s_logger.warning("cannot read config file: " + configPath);
			}
		}
		if (props == null) {
			props = loadFromFile(new File("config.properties"));
		}
		if (props == null) {
			InputStream in = ConfigUtil.class.getClassLoader()
					.getResourceAsStream("config.properties");
			if (in != null) {
				try {
					props = new Properties();
					props.load(new InputStreamReader(in, StandardCharsets.UTF_8));
				} catch (IOException ex) {
					props = null;
				} finally {
					closeQuietly(in);
				}
			}
		}
		if (props == null) {
			return;
		}
		putIfAbsent("-s", props.getProperty("server.ip"));
		putIfAbsent("-p", props.getProperty("server.port"));
		putIfAbsent("-i", props.getProperty("local.ip"));
		putIfAbsent("-l", props.getProperty("local.port"));
		putIfAbsent("-k", props.getProperty("password"));
		putIfAbsent("-m", props.getProperty("method"));
	}

	private Properties loadFromFile(File file) {
		if (file == null || !file.isFile()) {
			return null;
		}
		InputStream in = null;
		try {
			in = new FileInputStream(file);
			Properties props = new Properties();
			props.load(new InputStreamReader(in, StandardCharsets.UTF_8));
			return props;
		} catch (IOException ex) {
			return null;
		} finally {
			closeQuietly(in);
		}
	}

	private void putIfAbsent(String key, String value) {
		if (value != null && !values.containsKey(key)) {
			values.put(key, value);
		}
	}

	private void closeQuietly(InputStream in) {
		if (in != null) {
			try {
				in.close();
			} catch (IOException ignored) {
				// ignore
			}
		}
	}
}
