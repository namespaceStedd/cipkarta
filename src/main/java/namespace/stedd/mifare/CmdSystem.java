package namespace.stedd.mifare;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.mifare.type.SamAnswer;

import java.util.Arrays;

/**
 * Система команд.
 * @author Namespace Stedd
 */
public abstract class CmdSystem {

    /**
     * Считыватель Mifare.
     */
    protected final MifareReader reader;

    /**
     * Создание системы команд.
     *
     * @param reader считыватель Mifare.
     * @author Namespace Stedd
     */
    protected CmdSystem(MifareReader reader) {
        this.reader = reader;
    }

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param cmd отправляемая команда
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    protected static boolean isAnswerCorrect(MifareCmd cmd, byte... response) {
        return cmd.isAnswerCorrect(response);
    }

    /**
     * Выполнение команды с возвращением успешности выполнения.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return успешность выполнения команды
     */
    protected boolean applied(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        return cmd.isAnswerCorrect(response);
    }

    /**
     * Выполнение команды с возвращением однобайтового значения.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – один байт
     */
    public byte getByte(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        int startDataIndex = cmd.getAddress().length + 1;
        return cmd.isAnswerCorrect(response) ?
                response[startDataIndex] :
                0x00;
    }

    /**
     * Выполнение команды с возвращением массива данных.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – массив данных
     */
    protected byte[] getData(MifareCmd cmd, byte... data) {
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        int cmdAddressLength = cmd.getAddress().length,
                correctResponseLength = cmdAddressLength + cmd.getResponseDataLength(),
                startDataIndex = cmdAddressLength + 1;
        // Ожидаем 5 байт
        // Команда 2 байта
        // Индекс, получается, 2 байта команды + 1 байт ACK = 3
        // Соответственно, полезная нагрузка = 5 + 2 = 7 - 3 = 4
        return cmd.isAnswerCorrect(response) ?
                Arrays.copyOfRange(response, startDataIndex, response.length) :
                new byte[correctResponseLength - startDataIndex];
    }

    /**
     * Выполнение команды с возвращением массива динамических данных.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return результат команды – массив динамических данных
     */
    protected byte[] getDynamicDataOnly(MifareCmd cmd, byte... data) {
        // Формирование и отправка запроса, получение ответа
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        byte[] response = this.reader.receiveResponse(request);
        // Если ответ некорректный
        // Определение количества байт ответа, очертание границ
        int cmdAddressLength = cmd.getAddress().length,
                correctResponseLength = cmdAddressLength + cmd.getResponseDataLength(),
                startDataIndex = cmdAddressLength + 1;
        MifareCmd.DataInfo dataInfo = cmd.getDataInfo();
        // Получение полезной нагрузки ответа
        return cmd.isAnswerCorrect(response) && dataInfo.actual ?
                Arrays.copyOfRange(response, dataInfo.startDynamicDataOrdinal + dataInfo.lengthOfDynamicDataLength, response.length) :
                new byte[correctResponseLength - startDataIndex];
    }

    /**
     * Выполнение команды с использованием SAM-модуля.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param data дополнительные данные команды
     * @return ответ при работе с SAM-модулем
     */
    protected SamAnswer getSamData(MifareCmd cmd, byte... data) {
        return this.getSamData(cmd, false, data);
    }

    /**
     * Выполнение команды с использованием SAM-модуля.
     * @author Namespace Stedd
     * @param cmd исполняемая команда
     * @param codeChecking необходимость проверки кода ответа для получения дополнительных SW-байт
     * @param data дополнительные данные команды
     * @return ответ при работе с SAM-модулем
     */
    protected SamAnswer getSamData(MifareCmd cmd, boolean codeChecking, byte... data) {
        // Формирование и отправка запроса, получение ответа
        byte[] request = ExoByte.mergeByteArrays(
                cmd.getAddress(),
                data
        );
        // OLDTODO: byte[] response = request;
        byte[] response = this.reader.receiveResponse(request);
        // Определение параметров ответа
        // noinspection UnnecessaryLocalVariable
        int cmdAddressLength = cmd.getAddress().length,
                correctResponseLength = cmdAddressLength + cmd.getResponseDataLength(),
                startDataIndex = cmdAddressLength;
        MifareCmd.DataInfo dataInfo = cmd.getDataInfo();
        // Проверка корректности ответа
        boolean answerIsCorrect = MifareCmd.isAnswerCorrect(cmd, response);   // && dataInfo.isActual();
        // Копия полезных данных
        byte[] usefulData = //answerIsCorrect ?
                Arrays.copyOfRange(response, startDataIndex, response.length)/* :
                new byte[correctResponseLength - startDataIndex]*/;
        if (usefulData.length < 1) {
            usefulData = ExoCollection.leadToLength(1, usefulData);
        }
        // Проверка связности ошибки с SW
        boolean swError = usefulData[0] == RfidAnswer.UEM_SAM_APDU_ERR.getCode();
        if (!answerIsCorrect && !swError) {
            usefulData[0] = RfidAnswer.UEM_UNKNOWN_ERROR.getCode();
        }
        // Возвращение ответа в зависимости от корректности
        return SamAnswer.of(usefulData, codeChecking && !swError);
    }

}
