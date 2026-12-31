/* SPDX-License-Identifier: MIT
 * dnp3_outstation · el "código legado" DNP3 del corte vertical.
 *
 * Una estación remota (outstation) DNP3 sobre TCP armada con opendnp3 2.0.1
 * SIN MODIFICAR (Apache-2.0; third_party/pins.lock): su capa de enlace, su
 * capa de transporte y su outstation. De este repositorio es solo lo que
 * opendnp3 le pide a la plataforma, igual que en su ejemplo para AVR
 * (embedded/atmelavr/demooutstation, del que sale la forma de este archivo):
 *
 *   LoopExecutor      el `IExecutor`: una cola de tareas y unos pocos timers
 *   SocketRouter      el `ILinkRouter`: manda cada trama por el socket
 *   ConsoleLog        el `ILogHandler`: lo que opendnp3 registra, a stdout
 *   LoggedCommands    el `ICommandHandler`: acepta todo control y lo anota
 *   main              escuchar, aceptar una conexión, darle los bytes al
 *                     analizador de tramas de opendnp3 y correr el ejecutor
 *
 * No sabe que existe Mercury ni seL4. Es un proceso Linux: se puede correr en
 * el host con
 *     qemu-aarch64 build/guest/dnp3_outstation.elf 20001
 * y es exactamente el mismo archivo que corre dentro del sotBox.
 *
 * Lo que imprime es lo que el operador ve en la ventana del sotBox: si acá
 * aparece "OPERA", el legado ejecutó un control.
 *
 * Límites, a la vista:
 *  - El tiempo es lógico. LucAs no le da reloj al slot (ni clock_gettime ni
 *    un select con plazo), así que el ejecutor cuenta un milisegundo por
 *    vuelta de su lazo. Los plazos de opendnp3 (confirmaciones, selección
 *    previa a operar) no miden tiempo real.
 *  - Sin respuestas no solicitadas (`allowUnsolicited = false`) y sin
 *    confirmación de enlace: es lo que deja afuera el contrato de v0.4.
 *  - Un cliente por vez, como el servidor Modbus.
 *  - La memoria que opendnp3 pide con `new` sale del asignador de la libc
 *    mínima, que no devuelve nada: alcanza porque opendnp3 2.0 reserva todo al
 *    construirse.
 */
#include <mlibc.h>

#include <opendnp3/LogLevels.h>
#include <opendnp3/link/ILinkRouter.h>
#include <opendnp3/link/ILinkSession.h>
#include <opendnp3/link/LinkLayerParser.h>
#include <opendnp3/outstation/ICommandHandler.h>
#include <opendnp3/outstation/IOutstationApplication.h>
#include <opendnp3/outstation/Outstation.h>
#include <opendnp3/transport/TransportStack.h>
#include <openpal/executor/IExecutor.h>
#include <openpal/logging/ILogHandler.h>
#include <openpal/logging/LogRoot.h>

using namespace opendnp3;
using namespace openpal;

/* ------------------------------------------------------------------ */
/* Ejecutor: cola de tareas y timers sobre un tiempo lógico            */
/* ------------------------------------------------------------------ */

class LoopExecutor;

class LoopTimer : public ITimer
{
public:
	LoopTimer() : owner(nullptr), active(false), expires(0) {}

	virtual void Cancel() override final
	{
		active = false;
	}

	virtual MonotonicTimestamp ExpiresAt() override final
	{
		return expires;
	}

	LoopExecutor* owner;
	bool active;
	MonotonicTimestamp expires;
	Action0 action;
};

class LoopExecutor : public IExecutor
{
	static const unsigned MAX_TIMERS = 8;
	static const unsigned MAX_WORK = 16;

public:
	LoopExecutor() : now(0), head(0), count(0) {}

	virtual MonotonicTimestamp GetTime() override final
	{
		return MonotonicTimestamp(now);
	}

	virtual ITimer* Start(const TimeDuration& duration, const Action0& action) override final
	{
		return Start(GetTime().Add(duration), action);
	}

	virtual ITimer* Start(const MonotonicTimestamp& when, const Action0& action) override final
	{
		for (unsigned i = 0; i < MAX_TIMERS; i++)
		{
			if (!timers[i].active)
			{
				timers[i].active = true;
				timers[i].expires = when;
				timers[i].action = action;
				return &timers[i];
			}
		}
		printf("dnp3_outstation: sin timers libres\n");
		abort();
	}

	virtual void Post(const Action0& action) override final
	{
		if (count == MAX_WORK)
		{
			printf("dnp3_outstation: cola de tareas llena\n");
			abort();
		}
		work[(head + count++) % MAX_WORK] = action;
	}

	/* Corre todo lo pendiente y adelanta el tiempo lógico un milisegundo. */
	void Run()
	{
		now++;
		while (RunOneTimer() || RunOneTask())
		{
		}
	}

private:
	bool RunOneTimer()
	{
		for (unsigned i = 0; i < MAX_TIMERS; i++)
		{
			if (timers[i].active && timers[i].expires.milliseconds < now)
			{
				timers[i].active = false;
				Action0 copy(timers[i].action);
				copy.Apply();
				return true;
			}
		}
		return false;
	}

	bool RunOneTask()
	{
		if (count == 0)
		{
			return false;
		}
		Action0 copy(work[head]);
		head = (head + 1) % MAX_WORK;
		count--;
		copy.Apply();
		return true;
	}

	int64_t now;
	LoopTimer timers[MAX_TIMERS];
	Action0 work[MAX_WORK];
	unsigned head, count;
};

/* ------------------------------------------------------------------ */
/* Lo que opendnp3 manda, por el socket                                */
/* ------------------------------------------------------------------ */

class SocketRouter : public ILinkRouter
{
public:
	explicit SocketRouter(IExecutor& executor_) : executor(&executor_), fd(-1) {}

	void Attach(int fd_)
	{
		fd = fd_;
	}

	virtual void BeginTransmit(const ReadBufferView& frame, ILinkSession* session) override final
	{
		bool sent = fd >= 0 && send(fd, frame, frame.Size(), MSG_NOSIGNAL) == (ssize_t)frame.Size();
		printf("  -> responde %u bytes%s\n", (unsigned)frame.Size(), sent ? "" : " (NO SALIERON)");
		/* opendnp3 exige que el resultado llegue fuera de esta llamada. */
		auto done = [session, sent]() { session->OnTransmitResult(sent); };
		executor->PostLambda(done);
	}

private:
	IExecutor* executor;
	int fd;
};

/* ------------------------------------------------------------------ */
/* Lo que opendnp3 registra y lo que opera, a stdout                   */
/* ------------------------------------------------------------------ */

class ConsoleLog : public ILogHandler
{
public:
	virtual void Log(const LogEntry& entry) override final
	{
		printf("  opendnp3: %s\n", entry.GetMessage());
	}
};

class LoggedCommands : public ICommandHandler
{
	static CommandStatus Note(const char* verb, const char* kind, uint16_t index)
	{
		printf("  %s %s indice=%u\n", verb, kind, (unsigned)index);
		return CommandStatus::SUCCESS;
	}

public:
	virtual CommandStatus Select(const ControlRelayOutputBlock&, uint16_t i) override final { return Note("selecciona", "rele", i); }
	virtual CommandStatus Operate(const ControlRelayOutputBlock&, uint16_t i) override final { return Note("OPERA", "rele", i); }
	virtual CommandStatus Select(const AnalogOutputInt16&, uint16_t i) override final { return Note("selecciona", "salida16", i); }
	virtual CommandStatus Operate(const AnalogOutputInt16&, uint16_t i) override final { return Note("OPERA", "salida16", i); }
	virtual CommandStatus Select(const AnalogOutputInt32&, uint16_t i) override final { return Note("selecciona", "salida32", i); }
	virtual CommandStatus Operate(const AnalogOutputInt32&, uint16_t i) override final { return Note("OPERA", "salida32", i); }
	virtual CommandStatus Select(const AnalogOutputFloat32&, uint16_t i) override final { return Note("selecciona", "salidaF32", i); }
	virtual CommandStatus Operate(const AnalogOutputFloat32&, uint16_t i) override final { return Note("OPERA", "salidaF32", i); }
	virtual CommandStatus Select(const AnalogOutputDouble64&, uint16_t i) override final { return Note("selecciona", "salidaF64", i); }
	virtual CommandStatus Operate(const AnalogOutputDouble64&, uint16_t i) override final { return Note("OPERA", "salidaF64", i); }
};

/* ------------------------------------------------------------------ */
/* El proceso                                                          */
/* ------------------------------------------------------------------ */

static const uint16_t NUM_POINTS = 8;       /* de cada tipo: binarias, analógicas, contadores */
static const uint32_t MAX_APDU_SIZE = 249;  /* un fragmento = una trama de enlace */

static int parse_port(const char* s)
{
	int port = 0;
	for (; *s >= '0' && *s <= '9'; s++)
	{
		port = port * 10 + (*s - '0');
	}
	return port;
}

static int listen_on(int port)
{
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	int one = 1;
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = INADDR_ANY;
	if (listener < 0)
	{
		return -1;
	}
	setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(listener, (struct sockaddr*)&addr, sizeof addr) < 0 || listen(listener, 1) < 0)
	{
		return -1;
	}
	return listener;
}

/* Contenido inicial reconocible: lo que una lectura de clase 0 devuelve. */
static void load_points(Outstation& outstation)
{
	IDatabase& db = outstation.GetDatabase();
	for (uint16_t i = 0; i < NUM_POINTS; i++)
	{
		db.Update(Binary((i & 1) != 0, 0x01), i, EventMode::Suppress);
		db.Update(Analog(100.0 + i, 0x01), i, EventMode::Suppress);
		db.Update(Counter(1000u + i, 0x01), i, EventMode::Suppress);
	}
}

/* Una conexión: los bytes van al analizador de tramas de opendnp3, que le
 * entrega a su capa de enlace las que da por buenas. */
static void serve(int fd, LinkLayerParser& parser, TransportStack& stack, SocketRouter& router, LoopExecutor& executor)
{
	static unsigned long reads;
	router.Attach(fd);
	parser.Reset();
	stack.link.OnLowerLayerUp();
	executor.Run();
	for (;;)
	{
		WriteBufferView space = parser.WriteBuff();
		ssize_t n = recv(fd, space, space.Size(), 0);
		if (n <= 0)
		{
			break;
		}
		printf("#%lu llegan %d bytes\n", ++reads, (int)n);
		parser.OnRead((uint32_t)n, &stack.link);
		executor.Run();
	}
	stack.link.OnLowerLayerDown();
	executor.Run();
	router.Attach(-1);
}

extern "C" void cxx_run_static_constructors(void);

int main(int argc, char** argv)
{
	cxx_run_static_constructors();      /* los de opendnp3: nadie más los corre (cxx_support.cpp) */
	int port = argc > 1 ? parse_port(argv[1]) : 20000;

	LoopExecutor executor;
	ConsoleLog log;
	LogRoot root(&log, "outstation", levels::NORMAL);
	TransportStack stack(root, &executor, MAX_APDU_SIZE, nullptr, LinkConfig(false, false));
	LoggedCommands commands;

	OutstationConfig config;
	config.params.maxTxFragSize = MAX_APDU_SIZE;
	config.params.maxRxFragSize = MAX_APDU_SIZE;
	config.params.allowUnsolicited = false;

	Outstation outstation(config, DatabaseTemplate(NUM_POINTS, 0, NUM_POINTS, NUM_POINTS), executor, root,
	                      stack.transport, commands, DefaultOutstationApplication::Instance());
	stack.transport.SetAppLayer(&outstation);

	SocketRouter router(executor);
	stack.link.SetRouter(router);
	LinkLayerParser parser(root.GetLogger());
	load_points(outstation);

	int listener = listen_on(port);
	if (listener < 0)
	{
		printf("dnp3_outstation: no pude escuchar en %d (errno %d)\n", port, errno);
		return 1;
	}
	printf("dnp3_outstation: opendnp3 2.0.1 escuchando en :%d (dnp3 %u)\n", port, 1024u);
	for (;;)
	{
		int fd = accept(listener, nullptr, nullptr);
		if (fd < 0)
		{
			printf("dnp3_outstation: accept fallo (errno %d)\n", errno);
			return 1;
		}
		printf("maestro conectado\n");
		serve(fd, parser, stack, router, executor);
		printf("maestro desconectado\n");
		close(fd);
	}
}
