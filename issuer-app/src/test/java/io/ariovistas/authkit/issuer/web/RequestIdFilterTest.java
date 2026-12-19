package io.ariovistas.authkit.issuer.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RequestIdFilterTest {

    private String run(String incoming, AtomicReference<String> seen) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login");
        if (incoming != null) {
            request.addHeader(RequestIdFilter.HEADER, incoming);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        new RequestIdFilter().doFilter(request, response, new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                seen.set(MDC.get(RequestIdFilter.MDC_KEY));
            }
        });
        return response.getHeader(RequestIdFilter.HEADER);
    }

    @Test
    void aWellFormedIdIsKeptAndLogged() throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        assertThat(run("gateway-req-0001", seen)).isEqualTo("gateway-req-0001");
        assertThat(seen.get()).isEqualTo("gateway-req-0001");
        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).as("cleared after the request").isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"short", "has spaces in it", "line\nbreak-injection", "<script>alert(1)</script>"})
    void anythingElseIsReplacedWithAFreshId(String incoming) throws Exception {
        AtomicReference<String> seen = new AtomicReference<>();
        String id = run(incoming, seen);
        assertThat(id).isNotEqualTo(incoming).matches("[0-9a-f-]{36}");
        assertThat(seen.get()).isEqualTo(id);
    }

    @Test
    void requestsWithoutAnIdGetOne() throws Exception {
        assertThat(run(null, new AtomicReference<>())).matches("[0-9a-f-]{36}");
    }
}
