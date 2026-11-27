package CVE.com.example.Security.App.api;

import CVE.com.example.Security.App.domain.VulnerabilityRepository;
import CVE.com.example.Security.App.ingest.VulnerabilityEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

@Component
public class SseBroadcaster {

    private final List<SseEmitter> emitters = new CopyOnWriteArrayList<>();
    private final VulnerabilityRepository repo;

    public SseBroadcaster(VulnerabilityRepository repo) {
        this.repo = repo;
    }

    public SseEmitter subscribe() {
        SseEmitter emitter = new SseEmitter(0L); // 0 = never time out
        emitters.add(emitter);
        emitter.onCompletion(() -> emitters.remove(emitter));
        emitter.onTimeout(() -> emitters.remove(emitter));
        emitter.onError(e -> emitters.remove(emitter));
        try {
            emitter.send(SseEmitter.event().name("connected").data("ok"));
        } catch (IOException e) {
            emitters.remove(emitter);
        }
        return emitter;
    }

    public void send(String eventName, Object data) {
        for (SseEmitter emitter : emitters) {
            try {
                emitter.send(SseEmitter.event().name(eventName).data(data, MediaType.APPLICATION_JSON));
            } catch (Exception e) {
                emitters.remove(emitter);
            }
        }
    }

    @EventListener
    public void onVulnerability(VulnerabilityEvent event) {
        if (emitters.isEmpty()) return;
        repo.findById(event.vulnId()).ifPresent(v ->
                send(event.created() ? "new-vuln" : "vuln-updated", Dtos.VulnDto.from(v)));
    }

    @Scheduled(fixedRate = 20_000)
    public void heartbeat() {
        if (!emitters.isEmpty()) send("ping", "keep-alive");
    }
}
