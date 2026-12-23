// Shared by the Data Health and Telemetry pages: their JSON calls, and times shown as the analyst's
// own clock reads them.
(function() {
    "use strict";

    async function request(method, url, body) {
        const options = {method: method, credentials: "same-origin", headers: {"Accept": "application/json"}};
        if (body !== undefined) {
            options.headers["Content-Type"] = "application/json";
            options.body = JSON.stringify(body);
        }
        const response = await fetch(url, options);
        if (!response.ok) {
            let message = response.statusText;
            try { message = (await response.json()).error || message; } catch (e) { /* not JSON: the status says it */ }
            const error = new Error(message);
            error.status = response.status;
            throw error;
        }
        return response;
    }

    window.dhApi = {
        get: function(url) { return request("GET", url).then(function(r) { return r.json(); }); },
        text: function(url) { return request("GET", url).then(function(r) { return r.text(); }); },
        post: function(url, body) { return request("POST", url, body).then(function(r) { return r.json(); }); },
    };

    const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

    function pad(n) { return String(n).padStart(2, "0"); }

    // an ISO time, or milliseconds already, as milliseconds
    function ms(time) { return typeof time === "number" ? time : Date.parse(time); }

    function hm(time) { const d = new Date(ms(time)); return pad(d.getHours()) + ":" + pad(d.getMinutes()); }

    function day(time) { const d = new Date(ms(time)); return MONTHS[d.getMonth()] + " " + d.getDate(); }

    function dayTime(time) { return day(time) + " " + hm(time); }

    function weekTime(time) { return WEEKDAYS[new Date(ms(time)).getDay()] + " " + day(time) + ", " + hm(time); }

    function stamp(time) {
        const d = new Date(ms(time));
        const offset = -d.getTimezoneOffset();
        return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + hm(time) + ":" + pad(d.getSeconds())
            + " " + (offset < 0 ? "-" : "+") + pad(Math.floor(Math.abs(offset) / 60)) + ":" + pad(Math.abs(offset) % 60);
    }

    // a length of time in words: "3 hours", "a day"
    function span(milliseconds) {
        const seconds = Math.abs(milliseconds) / 1000;
        const minutes = seconds / 60, hours = minutes / 60, days = hours / 24;
        if (seconds < 45) { return "a few seconds"; }
        if (seconds < 90) { return "a minute"; }
        if (minutes < 45) { return Math.round(minutes) + " minutes"; }
        if (minutes < 90) { return "an hour"; }
        if (hours < 22) { return Math.round(hours) + " hours"; }
        if (hours < 36) { return "a day"; }
        if (days < 26) { return Math.round(days) + " days"; }
        if (days < 45) { return "a month"; }
        if (days < 320) { return Math.round(days / 30.4) + " months"; }
        if (days < 548) { return "a year"; }
        return Math.round(days / 365) + " years";
    }

    function ago(time) {
        const past = Date.now() - ms(time);
        return past >= 0 ? span(past) + " ago" : "in " + span(past);
    }

    // the local midnight after a time
    function nextDay(time) { const d = new Date(ms(time)); d.setHours(24, 0, 0, 0); return d.getTime(); }

    window.dhTime = {ms: ms, hm: hm, day: day, dayTime: dayTime, weekTime: weekTime, stamp: stamp, span: span, ago: ago, nextDay: nextDay};
})();
