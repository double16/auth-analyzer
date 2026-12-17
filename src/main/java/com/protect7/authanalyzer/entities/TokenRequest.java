package com.protect7.authanalyzer.entities;

import burp.api.montoya.http.HttpService;

public record TokenRequest(int id, byte[] request, HttpService httpService, int priority) {

}
