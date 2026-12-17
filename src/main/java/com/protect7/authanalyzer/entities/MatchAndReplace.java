package com.protect7.authanalyzer.entities;

public record MatchAndReplace(String match, String replace, boolean regex) {

	public MatchAndReplace(String match, String replace) {
		this(match, replace, false);
	}

}
